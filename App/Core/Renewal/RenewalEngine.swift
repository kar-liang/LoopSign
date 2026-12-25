import Foundation
import Observation

/// 续签引擎：把「确保回环与登录 → 刷新描述文件 → zsign 重签 → 回环安装 → 更新记录」串成一条流水线。
/// 首次 ID 签（`signAndInstall`）与到期自动续签（`runIfNeeded` / `renew`）共用同一套底层步骤。
@MainActor
@Observable
final class RenewalEngine {

    enum Phase: Equatable {
        case idle
        case preparing
        case refreshingProfile
        case signing
        case installing
        case finished
        case failed(String)
    }

    struct Progress: Equatable {
        var recordID: UUID?
        var appName: String
        var phase: Phase
        var detail: String
    }

    private(set) var progress: Progress?
    private(set) var isRunning = false
    private(set) var lastRunAt: Date?

    /// 按原包路径查项目当前签名设置（AppModel 注入）；续签优先用它，改设置即生效。
    var projectSettingsProvider: ((String) -> ProjectSignSettings?)?

    private let store: AppStore
    private let account: AppleIDSession
    private let vpn: LoopbackVPNManager
    private let pairing: PairingStore
    let identities = SigningIdentityService()
    private let signer: IPASigning = ZSignSigner()
    private let installer: IdeviceInstaller

    init(store: AppStore, account: AppleIDSession, vpn: LoopbackVPNManager, pairing: PairingStore) {
        self.store = store
        self.account = account
        self.vpn = vpn
        self.pairing = pairing
        self.installer = IdeviceInstaller(vpn: vpn, pairing: pairing)
    }

    // MARK: - 自动续签入口

    /// 蜂窝拦截时写入续签事件的文案（去重判定也按它匹配最近一条事件）。
    static let cellularSkipMessage = "当前为蜂窝网络且已关闭蜂窝续签，本轮自动续签已跳过"

    /// 检查所有到期记录并逐个续签。后台任务、回环连接、手动刷新都走这里。
    func runIfNeeded(force: Bool = false) async {
        guard !isRunning else { return }
        guard force || store.settings.autoRenewEnabled else {
            lastRunAt = Date()
            return
        }
        let due = store.records.filter { $0.autoRenew && (force || $0.nextRenewalAt(leadHours: store.settings.renewalLeadHours) <= Date()) }
        guard !due.isEmpty else {
            lastRunAt = Date()
            return
        }
        if !force, !store.settings.allowCellularRenewal, await NetworkReachability.isCellularOnly() {
            // 蜂窝拦截也要给界面反馈：更新进度文案并写一条续签事件，
            // 否则界面停在上一轮的旧进度，用户无从知道本轮为什么没续。
            // 事件按「最近一条同文案且在 6 小时内」去重，避免回前台/连隧道
            // 反复触发时刷屏（事件列表本身只有 60 条上限）。
            AppLog.info("renewal", "当前为蜂窝网络且已关闭蜂窝续签，本轮跳过（\(due.count) 个到期）")
            progress = Progress(recordID: nil, appName: "", phase: .finished, detail: "蜂窝网络下已跳过自动续签，可在「设置」允许蜂窝续签")
            if Self.shouldAppendCellularSkipEvent(lastEvent: store.events.first, now: Date()) {
                store.appendEvent(appName: "自动续签", message: Self.cellularSkipMessage, success: false)
            }
            lastRunAt = Date()
            return
        }

        isRunning = true
        // 逐条续签会按记录账号激活会话，整批结束后恢复续签前的当前账号，
        // 不让后台续签把用户正在用的账号悄悄切走；defer 保证抛错/提前返回也恢复。
        let originalAccount = account.account
        defer {
            isRunning = false
            lastRunAt = Date()
            if !originalAccount.isEmpty, account.account != originalAccount, account.hasAccount(originalAccount) {
                account.activate(appleID: originalAccount)
            }
        }

        // 只在开头查隧道：隧道未就绪不是应用本身的续签失败，不给记录打失败
        // 标记，等隧道连上后下一轮自动补续。账号会话逐条在 renewRecord 内
        // 按记录账号检查，当前账号会话失效不再拖死整批（0.2.4 审计修复）。
        do {
            try await ensureTunnelReady()
        } catch {
            AppLog.warn("renewal", "回环隧道未就绪，本轮续签跳过（\(due.count) 个到期）")
            progress = Progress(recordID: nil, appName: "", phase: .failed(error.localizedDescription), detail: error.localizedDescription)
            return
        }

        for record in due {
            if Task.isCancelled { break }
            await renewRecord(record)
        }
        progress = Progress(recordID: nil, appName: "", phase: .finished, detail: "本轮续签完成")
    }

    /// 系统取消类错误判定（纯逻辑，供单测）：任务取消与 URL 取消都算。
    /// 后台续签被系统收回时间时抛的就是这两类，不应记为续签失败。
    nonisolated static func isCancellation(_ error: Error) -> Bool {
        if error is CancellationError { return true }
        if let urlError = error as? URLError, urlError.code == .cancelled { return true }
        return false
    }

    /// 蜂窝跳过事件去重：最近一条事件已是同文案且在 6 小时内则不再写。
    nonisolated static func shouldAppendCellularSkipEvent(lastEvent: RenewalEvent?, now: Date) -> Bool {
        guard let lastEvent, lastEvent.message == cellularSkipMessage else { return true }
        return now.timeIntervalSince(lastEvent.date) >= 6 * 3600
    }

    /// 确保回环隧道可达（不含账号/配对检查）：用户开过内置回环时自动拉起，
    /// 外部 LocalDevVPN 已连接时探测直接通过。
    private func ensureTunnelReady() async throws {
        guard await vpn.ensureConnectedForRenewal() else {
            throw InstallError.loopbackNotConnected
        }
    }

    /// 确保回环隧道可达、Apple ID 已登录、配对文件就绪。
    func ensureTransportReady(appleID: String = "") async throws {
        try await ensureTunnelReady()

        if !appleID.isEmpty {
            guard account.hasAccount(appleID) else {
                throw AppleAuthError.protocolError("账号 \(appleID) 未添加，请先在「设置」添加该账号。")
            }
            if account.account != appleID {
                account.activate(appleID: appleID)
            }
        }

        if account.token == nil {
            let restored = await account.silentRelogin()
            guard restored else { throw AppleAuthError.invalidCredentials }
        }
        await account.loadTeams()
        guard pairing.hasPairing else { throw InstallError.pairingMissing }
    }

    // MARK: - 续签单个应用

    func renew(_ record: SignedAppRecord) async {
        guard !isRunning else {
            AppLog.info("renewal", "已有签名任务在运行，续签请求忽略")
            return
        }
        isRunning = true
        defer { isRunning = false; lastRunAt = Date() }
        await renewRecord(record)
    }

    private func renewRecord(_ record: SignedAppRecord) async {
        progress = Progress(recordID: record.id, appName: record.name, phase: .preparing, detail: "准备续签")
        var updated = record
        updated.lastRenewalAttemptAt = Date()
        store.upsert(updated)

        do {
            let inputURL = try originalURL(for: updated)
            // 重定位成功则把记录路径自愈为当前容器路径，后续不再靠候选兜底。
            if inputURL.path != updated.originalIPAPath {
                updated.originalIPAPath = inputURL.path
                store.upsert(updated)
            }
            try await ensureTransportReady(appleID: updated.appleID)
            let liveSettings = projectSettingsProvider?(updated.originalIPAPath) ?? updated.signSettings ?? ProjectSignSettings()
            let modified = try IPAModifier.apply(settings: liveSettings, iconPNG: Self.customIconData(settings: liveSettings), to: inputURL)
            defer { if modified.isTemporary { try? FileManager.default.removeItem(at: modified.url) } }
            // 项目的签名设置改过 Bundle ID 时，改包后的 ID 与本记录不一致：
            // 继续按旧 ID 申请描述文件只会签出装不上的包（或把旧副本装回来）。
            // 明确报错，引导在项目页按新设置重新签名（0.2.2 审计发现）。
            guard modified.metadata.bundleID == updated.bundleID else {
                throw SigningError.invalidInput("项目签名设置的 Bundle ID 已改为 \(modified.metadata.bundleID)，与本记录（\(updated.bundleID)）不一致，请在项目页重新签名。")
            }
            let result = try await prepareSignedIPA(appleID: updated.appleID, teamID: updated.teamID, bundleID: updated.bundleID, inputURL: modified.url, outputFileName: liveSettings.outputFileName)

            progress = Progress(recordID: record.id, appName: record.name, phase: .installing, detail: "覆盖安装到设备")
            try await installer.install(ipaURL: result.signedURL, bundleID: updated.bundleID) { [weak self] text in
                self?.progress = Progress(recordID: record.id, appName: record.name, phase: .installing, detail: text)
            }

            updated.signedIPAPath = result.signedURL.path
            updated.profileUUID = result.profile.uuid
            updated.profileName = result.profile.name
            updated.profileExpiresAt = result.profile.expirationDate
            updated.signedAt = Date()
            updated.renewalCount += 1
            updated.lastRenewalError = nil
            store.upsert(updated)
            store.appendEvent(appName: updated.name,
                              message: "续签成功，新有效期至 \(Self.dateText(result.profile.expirationDate))",
                              success: true)
            progress = Progress(recordID: record.id, appName: record.name, phase: .finished, detail: "续签成功")
        } catch {
            if Self.isCancellation(error) {
                // 后台任务被系统收回时间（BGAppRefresh 预算约 30 秒，装包常超）：
                // 不是续签本身失败，不打失败标记、不写失败事件，等 BGProcessing
                // 或下一轮补续。否则最近动态会出现假失败，到期提醒还会引用它。
                AppLog.warn("renewal", "续签被系统取消（后台时间不足），本轮不计失败：\(updated.name)")
                progress = Progress(recordID: record.id, appName: record.name, phase: .finished, detail: "后台时间不足，本轮未完成，稍后自动补续")
                return
            }
            AppLog.error("renewal", "续签失败 \(updated.name)：\(error.localizedDescription)")
            updated.lastRenewalError = error.localizedDescription
            store.upsert(updated)
            store.appendEvent(appName: updated.name, message: "续签失败：\(error.localizedDescription)", success: false)
            progress = Progress(recordID: record.id, appName: record.name, phase: .failed(error.localizedDescription), detail: error.localizedDescription)
        }
    }

    private static func customIconData(settings: ProjectSignSettings) -> Data? {
        guard !settings.customIconFileName.isEmpty else { return nil }
        let url = SharedContainer.rootURL
            .appendingPathComponent("Projects/Icons", isDirectory: true)
            .appendingPathComponent(settings.customIconFileName)
        guard let data = try? Data(contentsOf: url) else {
            // 图标文件丢了（项目被删等）：续签不能因此失败，退回原图标但留日志
            AppLog.error("sign", "自定义图标文件缺失（\(settings.customIconFileName)），本次用原包图标")
            return nil
        }
        return data
    }

    // MARK: - 首次 ID 签

    /// 导入 IPA → 申请证书/描述文件 → 重签名 → 安装 → 建立续签记录。
    func signAndInstall(ipaURL: URL, appleID: String, teamID: String, settings: ProjectSignSettings = ProjectSignSettings(), replaceDifferentTeam: Bool = false) async throws -> SignedAppRecord {
        guard !isRunning else { throw AppleAuthError.protocolError("已有签名任务在运行，请等它完成。") }
        isRunning = true
        defer { isRunning = false; lastRunAt = Date() }

        let iconData = Self.customIconData(settings: settings)
        if !settings.customIconFileName.isEmpty, iconData == nil {
            throw SigningError.invalidInput("自定义图标文件已丢失，请在详情页重新选择图标。")
        }
        let modified = try IPAModifier.apply(settings: settings, iconPNG: iconData, to: ipaURL)
        defer { if modified.isTemporary { try? FileManager.default.removeItem(at: modified.url) } }
        let metadata = modified.metadata
        progress = Progress(recordID: nil, appName: metadata.appName, phase: .preparing, detail: "检查签名环境")
        let effectiveAppleID = settings.appleID.isEmpty ? appleID : settings.appleID
        try await ensureTransportReady(appleID: effectiveAppleID)
        // 团队回退不能无条件用调用方传入的 teamID：项目固定账号 B、当前账号 A 时，
        // teamID 参数是 A 的团队，串台会拿 A 的团队给 B 签名（0.2.4 审计修复）。
        // 固定账号时改用 B 条目里存的团队，存的团队已失效再用 B 的当前选中团队；
        // ensureTransportReady 已激活生效账号并 loadTeams，下面的入参都来自生效账号。
        let effectiveTeamID = Self.resolveTeamID(settingsTeamID: settings.teamID,
                                                 settingsAppleID: settings.appleID,
                                                 callerTeamID: teamID,
                                                 storedTeamID: account.accounts.first { $0.appleID == effectiveAppleID }?.teamID ?? "",
                                                 loadedTeamIDs: account.teams.map(\.teamID),
                                                 selectedTeamID: account.selectedTeam?.teamID ?? account.selectedTeamID)
        guard !effectiveTeamID.isEmpty else { throw AppleAuthError.protocolError("未选择开发团队") }
        let result = try await prepareSignedIPA(appleID: effectiveAppleID, teamID: effectiveTeamID, bundleID: metadata.bundleID, inputURL: modified.url, outputFileName: settings.outputFileName)

        progress = Progress(recordID: nil, appName: metadata.appName, phase: .installing, detail: "安装到设备")
        try await installer.install(ipaURL: result.signedURL, bundleID: metadata.bundleID, replaceDifferentTeam: replaceDifferentTeam) { [weak self] text in
            self?.progress = Progress(recordID: nil, appName: metadata.appName, phase: .installing, detail: text)
        }

        // 同一 Bundle ID + Apple ID 重签时复用原记录（保留续签计数），避免重复记录占满列表。
        // 必须按生效账号匹配：项目固定账号 B、当前账号 A 时用参数 appleID（A）匹配
        // 会找不到 B 的旧记录而重复建一条（0.2.4 审计修复 S5）。
        let existing = Self.reusableRecord(in: store.records, bundleID: metadata.bundleID, appleID: effectiveAppleID)
        var record = SignedAppRecord(name: metadata.appName,
                                     bundleID: metadata.bundleID,
                                     version: metadata.version,
                                     originalIPAPath: ipaURL.path,
                                     signedIPAPath: result.signedURL.path,
                                     appleID: effectiveAppleID,
                                     teamID: effectiveTeamID,
                                     profileUUID: result.profile.uuid,
                                     profileName: result.profile.name,
                                     signedAt: Date(),
                                     profileExpiresAt: result.profile.expirationDate)
        record.signSettings = settings
        if let existing {
            record.id = existing.id
            record.renewalCount = existing.renewalCount
            record.autoRenew = existing.autoRenew
        }
        store.upsert(record)
        // 同一项目文件改用新 Bundle ID（或换账号）重签后，旧记录的自动续签
        // 必须停用：否则后台续签会按旧记录把旧副本装回来（0.2.0 审计指出、
        // 0.2.2 未落地，0.2.3 补上）。记录本身保留，可在「应用」页手动续签。
        for supersededID in Self.supersededRecordIDs(records: store.records, keepingID: record.id, originalIPAPath: ipaURL.path) {
            store.update(id: supersededID) { $0.autoRenew = false }
            AppLog.info("renewal", "旧签名记录已停用自动续签（同一项目已按新设置重签）：\(supersededID)")
        }
        AppLog.info("renewal", "ID 签成功：\(metadata.appName)（\(metadata.bundleID)），有效期至 \(Self.dateText(result.profile.expirationDate))")
        store.appendEvent(appName: metadata.appName,
                          message: "ID 签成功，有效期至 \(Self.dateText(result.profile.expirationDate))",
                          success: true)
        progress = Progress(recordID: record.id, appName: record.name, phase: .finished, detail: "签名并安装完成")
        return record
    }

    // MARK: - 重新安装已签包

    /// 把已保存的已签名 IPA 直接装回设备（不重新签名，不改变有效期）。
    func installSigned(_ record: SignedAppRecord) async {
        guard !isRunning else { return }
        isRunning = true
        defer { isRunning = false; lastRunAt = Date() }
        progress = Progress(recordID: record.id, appName: record.name, phase: .installing, detail: "重新安装已签名包")
        do {
            try await ensureTransportReady()
            guard let signedPath = Self.resolvePackage(
                    storedPath: record.signedIPAPath,
                    rootPath: SharedContainer.rootURL.path,
                    fileExists: { FileManager.default.fileExists(atPath: $0) }) else {
                AppLog.error("renewal", "重新安装找包失败 \(record.name)：已存路径 \(record.signedIPAPath)")
                throw SigningError.invalidInput("已签名 IPA 文件不存在，请重新签名。")
            }
            let signedURL = URL(fileURLWithPath: signedPath)
            try await installer.install(ipaURL: signedURL, bundleID: record.bundleID) { [weak self] text in
                self?.progress = Progress(recordID: record.id, appName: record.name, phase: .installing, detail: text)
            }
            store.appendEvent(appName: record.name, message: "重新安装成功", success: true)
            progress = Progress(recordID: record.id, appName: record.name, phase: .finished, detail: "重新安装完成")
        } catch {
            store.appendEvent(appName: record.name, message: "重新安装失败：\(error.localizedDescription)", success: false)
            progress = Progress(recordID: record.id, appName: record.name, phase: .failed(error.localizedDescription), detail: error.localizedDescription)
        }
    }

    // MARK: - 公共步骤

    private struct SignedResult {
        let profile: ProvisioningProfile
        let signedURL: URL
    }

    /// 准备签名：开发者服务 401/403 时静默重登一次后重试（令牌过期自愈）。
    private func prepareSignedIPA(appleID: String, teamID: String = "", bundleID: String, inputURL: URL, outputFileName: String = "") async throws -> SignedResult {
        do {
            return try await prepareSignedIPAOnce(appleID: appleID, teamID: teamID, bundleID: bundleID, inputURL: inputURL, outputFileName: outputFileName)
        } catch DeveloperServicesError.unauthorized {
            AppLog.warn("renewal", "开发者服务令牌失效，静默重登后重试签名准备")
            guard await account.refreshAfterUnauthorized() else {
                throw DeveloperServicesError.unauthorized
            }
            return try await prepareSignedIPAOnce(appleID: appleID, teamID: teamID, bundleID: bundleID, inputURL: inputURL, outputFileName: outputFileName)
        }
    }

    /// 描述文件校验：过期 / 不覆盖 Bundle ID / 未包含签名证书返回问题描述，合格返回 nil。
    /// 证书不在描述文件里时 zsign 能签但 installd 会拒绝，须在签名准备阶段拦下。
    nonisolated static func profileProblem(_ profile: ProvisioningProfile, bundleID: String, certificateDER: Data?) -> String? {
        if profile.isExpired { return "下载到的描述文件已过期" }
        if !profile.covers(bundleID: bundleID) { return "描述文件不覆盖 \(bundleID)" }
        if let certificateDER, !profile.containsCertificate(der: certificateDER) {
            return "描述文件未包含签名证书"
        }
        return nil
    }

    /// PEM 证书转 DER（校验描述文件包含关系用）。
    nonisolated static func der(fromPEM pem: String) -> Data? {
        let body = pem
            .components(separatedBy: .newlines)
            .filter { !$0.hasPrefix("-----") }
            .joined()
        return Data(base64Encoded: body, options: .ignoreUnknownCharacters)
    }

    /// 签名团队解析（纯逻辑，供单测）：项目固定了团队直接用；跟随当前账号时用
    /// 调用方传入的当前团队；固定账号但未固定团队时用该账号条目里存的团队，
    /// 存的团队不在已加载团队列表（已失效）时回退到该账号当前选中团队。
    /// loadedTeamIDs 为空表示团队列表未加载成功，此时信任存的团队，
    /// 后续 prepareSignedIPAOnce 的成员校验在列表为空时同样跳过。
    nonisolated static func resolveTeamID(settingsTeamID: String,
                                          settingsAppleID: String,
                                          callerTeamID: String,
                                          storedTeamID: String,
                                          loadedTeamIDs: [String],
                                          selectedTeamID: String) -> String {
        if !settingsTeamID.isEmpty { return settingsTeamID }
        if settingsAppleID.isEmpty { return callerTeamID }
        if !storedTeamID.isEmpty, loadedTeamIDs.isEmpty || loadedTeamIDs.contains(storedTeamID) {
            return storedTeamID
        }
        return selectedTeamID
    }

    /// 同一 Bundle ID + 生效账号已有记录时复用它（纯逻辑，供单测）。
    nonisolated static func reusableRecord(in records: [SignedAppRecord], bundleID: String, appleID: String) -> SignedAppRecord? {
        records.first { $0.bundleID == bundleID && $0.appleID == appleID }
    }

    /// App ID 选择：通配优先（覆盖所有 Bundle ID、零名额消耗），其次精确匹配本 App。
    /// 同一原始 IPA 已有新记录时，应停用自动续签的旧记录（仍开着自动续签的那些）。
    nonisolated static func supersededRecordIDs(records: [SignedAppRecord], keepingID: UUID, originalIPAPath: String) -> [UUID] {
        records.filter { $0.id != keepingID && $0.originalIPAPath == originalIPAPath && $0.autoRenew }.map(\.id)
    }

    nonisolated static func selectAppID(from appIDs: [AppIDRecord], bundleID: String) -> AppIDRecord? {
        if let wildcard = appIDs.first(where: { $0.identifier == "*" || $0.identifier.hasSuffix(".*") }) {
            return wildcard
        }
        return appIDs.first { $0.identifier.caseInsensitiveCompare(bundleID) == .orderedSame }
    }

    private func prepareSignedIPAOnce(appleID: String, teamID requestedTeamID: String = "", bundleID: String, inputURL: URL, outputFileName: String = "") async throws -> SignedResult {
        guard let token = account.token else { throw AppleAuthError.invalidCredentials }
        let developer = account.makeDeveloperClient(token: token)

        let teamID = requestedTeamID.isEmpty ? (account.selectedTeam?.teamID ?? account.selectedTeamID) : requestedTeamID
        guard !teamID.isEmpty else { throw AppleAuthError.protocolError("未选择开发团队") }
        if !account.teams.isEmpty, !account.teams.contains(where: { $0.teamID == teamID }) {
            throw AppleAuthError.protocolError("团队 \(teamID) 不在当前登录账号下，请在项目设置里改回可用团队。")
        }
        // 本机配对材料不含 udid：installer 会开一次 RSD 会话学到并写回配对文件。
        let udid = try await installer.deviceUDID()

        // 1. 注册设备（已注册则跳过）
        AppLog.info("renewal", "签名准备：查询团队设备（UDID \(udid)）")
        let devices = try await developer.listDevices(teamID: teamID)
        if !devices.contains(where: { $0.deviceNumber.caseInsensitiveCompare(udid) == .orderedSame }) {
            AppLog.info("renewal", "签名准备：注册设备")
            try await developer.registerDevice(teamID: teamID, udid: udid, name: "LoopSign")
        }
        AppLog.info("renewal", "签名准备：设备就绪")

        // 2. App ID：优先团队通配（零名额消耗），其次本 App 专属，
        // 都没有则创建专属 App ID（新建个人团队没有通配 ID，
        // 2026-12-18 真机实测卡死于此；AltStore 同样按需创建）。
        let appIDs = try await developer.listAppIDs(teamID: teamID)
        let appID: AppIDRecord
        if let selected = Self.selectAppID(from: appIDs, bundleID: bundleID) {
            appID = selected
            AppLog.info("renewal", "签名准备：使用 App ID \(selected.identifier)")
        } else {
            AppLog.info("renewal", "签名准备：创建 App ID \(bundleID)")
            appID = try await developer.createAppID(teamID: teamID, identifier: bundleID, name: "LoopSign \(bundleID)")
            AppLog.info("renewal", "签名准备：App ID 已创建 \(appID.identifier)")
        }

        // 3. 证书 + 私钥（先于描述文件：首次签名新建的证书必须进描述文件，
        // 否则 installd 以证书/描述文件不匹配拒绝，2026-12-18 真机前审计）
        AppLog.info("renewal", "签名准备：确保签名证书")
        let identity = try await identities.ensureIdentity(appleID: appleID, teamID: teamID, developer: developer)
        guard let keyPEM = identities.privateKeyPEM(appleID: appleID) else { throw IdentityError.keyMissing }

        // 4. 下载并校验描述文件。新建 App ID / 新证书后 Apple 生成描述文件
        // 可能有短暂延迟（不覆盖 Bundle ID 或未包含新证书）：校验不过时
        // 等 3 秒重下载一次（触发重新生成），仍不过才报错。
        // 2026-12-18 0.1.27 首装前审计。
        AppLog.info("renewal", "签名准备：下载描述文件")
        progress = Progress(recordID: progress?.recordID, appName: progress?.appName ?? "", phase: .refreshingProfile, detail: "下载描述文件")
        let certificateDER = Self.der(fromPEM: identity.certificatePEM)
        var profile = try await developer.downloadProfile(teamID: teamID, appIDID: appID.appIDID)
        if let problem = Self.profileProblem(profile, bundleID: bundleID, certificateDER: certificateDER) {
            AppLog.warn("renewal", "签名准备：描述文件校验未过（\(problem)），3 秒后重新下载")
            try await Task.sleep(nanoseconds: 3_000_000_000)
            profile = try await developer.downloadProfile(teamID: teamID, appIDID: appID.appIDID)
            if let problem = Self.profileProblem(profile, bundleID: bundleID, certificateDER: certificateDER) {
                throw AppleAuthError.protocolError("描述文件校验未过：\(problem)。稍后重试通常可自愈（Apple 生成延迟）。")
            }
        }
        AppLog.info("renewal", "签名准备：描述文件就绪（覆盖 \(bundleID)，含签名证书）")

        // 5. zsign 重签名
        progress = Progress(recordID: progress?.recordID, appName: progress?.appName ?? "", phase: .signing, detail: "zsign 重签名")
        let signedDirectory = SharedContainer.rootURL.appendingPathComponent("Signed", isDirectory: true)
        try FileManager.default.createDirectory(at: signedDirectory, withIntermediateDirectories: true)
        let trimmedName = outputFileName.trimmingCharacters(in: .whitespaces)
            .replacingOccurrences(of: "/", with: "_")
        let outputURL = signedDirectory.appendingPathComponent(
            trimmedName.isEmpty ? "\(bundleID)-\(Int(Date().timeIntervalSince1970)).ipa" : "\(trimmedName).ipa")
        let request = SigningRequest(inputURL: inputURL,
                                     outputURL: outputURL,
                                     materials: SigningMaterials(certificatePEM: identity.certificatePEM,
                                                                 privateKeyPEM: keyPEM,
                                                                 provisioningProfile: profile,
                                                                 entitlementsPlist: nil),
                                     options: SigningOptions(force: true))
        let signedURL = try await signer.sign(request)
        return SignedResult(profile: profile, signedURL: signedURL)
    }

    /// 找包候选路径（纯逻辑，供单测）：记录里存的是签名当时的绝对路径，
    /// 重装/重签后 App Group 容器 UUID 变化，绝对路径即失效（项目页存相对
    /// 路径所以不受影响，2026-12-25 真机续签找不到包即此因）。候选顺序：
    /// 原绝对路径 → 按 Projects/Signed/Imports 后缀重定位到当前容器 →
    /// 按文件名在库目录（Projects、Signed、容器根）重定位。
    nonisolated static func packageCandidates(storedPath: String, rootPath: String) -> [String] {
        guard !storedPath.isEmpty else { return [] }
        var candidates = [storedPath]
        if !storedPath.hasPrefix("/") {
            candidates.append((rootPath as NSString).appendingPathComponent(storedPath))
        }
        for marker in ["/Projects/", "/Signed/", "/Imports/"] {
            if let range = storedPath.range(of: marker, options: .backwards) {
                let suffix = String(storedPath[range.lowerBound...].dropFirst())
                candidates.append((rootPath as NSString).appendingPathComponent(suffix))
                break
            }
        }
        let fileName = (storedPath as NSString).lastPathComponent
        if !fileName.isEmpty {
            for directory in ["Projects", "Signed", ""] {
                let base = directory.isEmpty ? rootPath
                    : (rootPath as NSString).appendingPathComponent(directory)
                candidates.append((base as NSString).appendingPathComponent(fileName))
            }
        }
        var seen = Set<String>()
        return candidates.filter { seen.insert($0).inserted }
    }

    /// 在候选中找第一个存在的文件（纯逻辑，fileExists 注入供单测）。
    nonisolated static func resolvePackage(storedPath: String, rootPath: String,
                                           fileExists: (String) -> Bool) -> String? {
        packageCandidates(storedPath: storedPath, rootPath: rootPath).first(where: fileExists)
    }

    private func originalURL(for record: SignedAppRecord) throws -> URL {
        let rootPath = SharedContainer.rootURL.path
        let exists: (String) -> Bool = { FileManager.default.fileExists(atPath: $0) }
        if let path = Self.resolvePackage(storedPath: record.originalIPAPath, rootPath: rootPath, fileExists: exists) {
            if path != record.originalIPAPath {
                AppLog.info("renewal", "原始 IPA 路径已重定位：\(record.originalIPAPath) → \(path)")
            }
            return URL(fileURLWithPath: path)
        }
        if let path = Self.resolvePackage(storedPath: record.signedIPAPath, rootPath: rootPath, fileExists: exists) {
            AppLog.warn("renewal", "原始 IPA 不存在，改用已签名 IPA 续签：\(path)")
            return URL(fileURLWithPath: path)
        }
        // 失败必须落日志：候选路径与存在性全记，方便真机判读（此前只抛错、
        // 日志文件里看不到失败原因）。
        let originalCandidates = Self.packageCandidates(storedPath: record.originalIPAPath, rootPath: rootPath)
        let signedCandidates = Self.packageCandidates(storedPath: record.signedIPAPath, rootPath: rootPath)
        AppLog.error("renewal", """
            续签找包失败 \(record.name)：容器根 \(rootPath)；\
            原始候选 \(originalCandidates.map { "\($0)=\(exists($0))" }.joined(separator: ", "))；\
            已签名候选 \(signedCandidates.map { "\($0)=\(exists($0))" }.joined(separator: ", "))
            """)
        throw SigningError.invalidInput("原始 IPA 与已签名 IPA 都不存在，无法续签 \(record.name)。")
    }

    static func dateText(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "zh_CN")
        formatter.dateFormat = "M月d日 HH:mm"
        return formatter.string(from: date)
    }
}
