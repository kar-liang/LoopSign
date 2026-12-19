import Foundation
import Observation

/// Apple ID 登录会话：封装 GrandSlam 登录、双重认证、团队列表，并把凭据落到钥匙串。
/// 密码与登录会话都保存在本机钥匙串（仅本机、首次解锁后可读），供后台自动续签静默重登。
///
/// 防锁号：所有登录尝试（手动/静默）都经过 LoginGuard 熔断（按账号隔离，互不连带）——拒绝 2 次暂停 15 分钟，
/// 锁号立即暂停 1 小时并删除已存密码，服务繁忙暂停 10 分钟；登录单飞，避免并发尝试。
@MainActor
@Observable
final class AppleIDSession {
    enum State: Equatable {
        case idle
        case authenticating
        case twoFactor(TwoFactorChallenge)
        case authenticated
        case failed(String)
    }
    enum TeamLoadState: Equatable {
        case idle
        case loading
        case loaded
        case empty
        case failed(String)
    }

    private(set) var state: State = .idle
    /// 双重认证过程中的错误提示（验证码错误等），不退出 2FA 流程。
    private(set) var twoFactorError: String?
    private(set) var teamLoadState: TeamLoadState = .idle
    /// 已添加的账号条目（多账号：每账号独立会话/密码/团队，当前活动账号见 account）。
    struct AccountEntry: Codable, Identifiable, Hashable {
        var appleID: String
        var teamID: String = ""
        var addedAt: Date = Date()
        var id: String { appleID }
    }

    private(set) var accounts: [AccountEntry] = []
    private(set) var account: String = ""
    private(set) var token: AppleIDSessionToken?
    private(set) var teams: [DeveloperTeam] = []
    /// 登录/双重认证进行中的目标账号：成功前不切换活动账号，失败或取消时不留幻影账号。
    private(set) var pendingAccount: String?
    /// 团队请求的序号与在途/已加载账号：切账号后旧请求结果按序号丢弃，避免串团队。
    private var teamsRequestSerial = 0
    private var teamsLoadingFor: String?
    private var teamsLoadedFor: String?
    private var loginInFlight = false
    var selectedTeamID: String = "" {
        didSet {
            if let index = accounts.firstIndex(where: { $0.appleID == account }) {
                accounts[index].teamID = selectedTeamID
                persistAccounts()
            }
        }
    }

    private let anisette: AnisetteVault
    private let client: GrandSlamClient
    private let keychainService = "com.loopsign.appleid"
    private let tokenVersionKey = "appleid.tokenVersion"
    /// 熔断状态按账号隔离存储（字典）；legacyGuardKey 是旧版全局键，首次运行转入新存储后删除。
    private let guardStoreKey = "appleid.loginGuard.v2"
    private let legacyGuardKey = "appleid.loginGuard"
    /// 单账号旧版迁移完成标记：写过后不再触发迁移，删光账号也不会复活旧账号。
    private let migratedKey = "appleid.migratedV2"
    /// 2 = SRP 登录 + apptokens 换取的 Xcode 开发者服务令牌（0.1.2 及以前存的是旧格式，需丢弃重登）
    private let currentTokenVersion = 2
    private var guardStore: LoginGuardStore {
        didSet { persistGuardStore() }
    }

    init(anisette: AnisetteVault) {
        self.anisette = anisette
        self.client = GrandSlamClient(anisette: anisette)
        let defaults = SharedContainer.defaults
        if let data = defaults.data(forKey: guardStoreKey),
           let decoded = try? JSONDecoder().decode(LoginGuardStore.self, from: data) {
            self.guardStore = decoded
        } else {
            self.guardStore = LoginGuardStore()
        }
        // 旧版全局熔断状态：先捕获其所属账号（restore 的旧版迁移会清掉 appleid.account），
        // restore 后转入按账号存储并删除全局键；无所属账号可归时直接废弃。
        let legacyGuard = defaults.data(forKey: legacyGuardKey)
            .flatMap { try? JSONDecoder().decode(LoginGuard.self, from: $0) }
        let legacyOwner = defaults.string(forKey: "appleid.account") ?? ""
        restore()
        if let legacyGuard {
            let owner = !legacyOwner.isEmpty ? legacyOwner : account
            if !owner.isEmpty {
                guardStore.seed(legacyGuard, for: owner)
                // init 期间属性观察者不触发，didSet 的自动落盘不会执行，这里显式写一次
                persistGuardStore()
            }
            defaults.removeObject(forKey: legacyGuardKey)
        }
        if token != nil {
            Task { await loadTeams() }
        }
    }

    var isAuthenticated: Bool { token != nil }
    var isBusy: Bool { state == .authenticating }

    var selectedTeam: DeveloperTeam? {
        teams.first { $0.teamID == selectedTeamID } ?? teams.first
    }

    /// 当前登录暂停剩余分钟数（0 表示未暂停），供界面提示；登录进行中按目标账号计。
    var loginPauseMinutes: Int {
        pauseMinutes(for: pendingAccount ?? account)
    }

    private func pauseMinutes(for appleID: String) -> Int {
        let remaining = guardStore.remainingPause(for: appleID)
        return remaining > 0 ? max(1, Int(ceil(remaining / 60))) : 0
    }

    // MARK: - Session restore

    private func sessionKey(_ appleID: String) -> String { "session.\(appleID)" }
    private func passwordKey(_ appleID: String) -> String { "password.\(appleID)" }

    private func persistAccounts() {
        if let data = try? JSONEncoder().encode(accounts) {
            SharedContainer.defaults.set(data, forKey: "appleid.accounts")
        }
        SharedContainer.defaults.set(account, forKey: "appleid.active")
    }

    private func restore() {
        let defaults = SharedContainer.defaults
        var accountsData: AccountsDataState = .absent
        if let data = defaults.data(forKey: "appleid.accounts") {
            if let decoded = try? JSONDecoder().decode([AccountEntry].self, from: data) {
                accounts = decoded
                accountsData = .decoded
            } else {
                accountsData = .corrupt
                AppLog.warn("auth", "账号列表数据损坏，已忽略（不以旧版数据覆盖）")
            }
        }
        let migrated = migrateLegacyAccountIfNeeded(accountsData: accountsData)
        let active = defaults.string(forKey: "appleid.active") ?? ""
        account = accounts.contains(where: { $0.appleID == active }) ? active : (accounts.first?.appleID ?? "")
        if migrated { persistAccounts() }
        loadActiveSession()
    }

    /// 新格式账号列表的读取状态，供旧版迁移决策区分「从未写过」与「写过但为空/损坏」。
    enum AccountsDataState: Equatable {
        /// 从未写过新格式列表（真正的旧版升级）
        case absent
        /// 新格式列表可读（含空数组：用户删光了账号）
        case decoded
        /// 新格式列表存在但解码失败
        case corrupt
    }

    enum LegacyMigrationDecision: Equatable {
        /// 搬旧钥匙串条目并新建账号条目
        case migrate
        /// 只清旧键，不重迁（新版已接管或新格式数据损坏）
        case clearLegacyOnly
        /// 已迁移或无旧数据，无事可做
        case none
    }

    /// 旧版迁移决策（纯逻辑，可单测）：触发条件是「未写迁移标记且旧 appleid.account 存在」，
    /// 不再以 accounts 为空触发——删光账号后重启不会复活旧账号，
    /// accounts 数据损坏时也不会拿旧 session 覆盖。
    nonisolated static func migrationDecision(migrated: Bool, legacyAccount: String, accountsData: AccountsDataState) -> LegacyMigrationDecision {
        guard !migrated, !legacyAccount.isEmpty else { return .none }
        // 新格式列表从未写过才真正迁移；已写过（哪怕为空或损坏）说明新版已接管，旧键仅清理
        return accountsData == .absent ? .migrate : .clearLegacyOnly
    }

    /// 单账号旧版迁移（一次性）：把旧钥匙串条目搬到按账号命名的键下，
    /// 迁移后清除旧键并写迁移完成标记。返回是否新建了账号条目。
    private func migrateLegacyAccountIfNeeded(accountsData: AccountsDataState) -> Bool {
        let defaults = SharedContainer.defaults
        let legacy = defaults.string(forKey: "appleid.account") ?? ""
        let decision = Self.migrationDecision(migrated: defaults.bool(forKey: migratedKey),
                                              legacyAccount: legacy,
                                              accountsData: accountsData)
        var createdEntry = false
        switch decision {
        case .migrate:
            if let data = KeychainStore.get(service: keychainService, account: "session") {
                try? KeychainStore.set(data, service: keychainService, account: sessionKey(legacy))
            }
            if let data = KeychainStore.get(service: keychainService, account: "password") {
                try? KeychainStore.set(data, service: keychainService, account: passwordKey(legacy))
            }
            accounts = [AccountEntry(appleID: legacy,
                                     teamID: defaults.string(forKey: "appleid.team") ?? "")]
            createdEntry = true
            clearLegacyAccountKeys()
        case .clearLegacyOnly:
            // 0.2.3 已迁移过（accounts 已是新格式）或新格式数据损坏：旧键只是残留，清掉即可，不重迁
            clearLegacyAccountKeys()
        case .none:
            break
        }
        // 新版首次运行即封存迁移：此后旧键即使再出现也不触发迁移
        if !defaults.bool(forKey: migratedKey) {
            defaults.set(true, forKey: migratedKey)
        }
        return createdEntry
    }

    private func clearLegacyAccountKeys() {
        let defaults = SharedContainer.defaults
        defaults.removeObject(forKey: "appleid.account")
        defaults.removeObject(forKey: "appleid.team")
        KeychainStore.delete(service: keychainService, account: "session")
        KeychainStore.delete(service: keychainService, account: "password")
    }

    /// 登录账号规范化（纯逻辑，可单测）：大小写不敏感命中已有账号时沿用其原始写法，
    /// 避免同一账号出现两个条目；新账号统一小写作为规范形。
    nonisolated static func canonicalAppleID(input: String, existing: [String]) -> String {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if let match = existing.first(where: { $0.caseInsensitiveCompare(trimmed) == .orderedSame }) {
            return match
        }
        return trimmed.lowercased()
    }

    private func loadActiveSession() {
        token = nil
        teams = []
        teamsLoadedFor = nil
        teamsLoadingFor = nil
        teamsRequestSerial += 1 // 作废在途的团队请求结果，避免切账号后旧结果落回来
        teamLoadState = .idle
        selectedTeamID = accounts.first(where: { $0.appleID == account })?.teamID ?? ""
        guard !account.isEmpty else { state = .idle; return }
        if SharedContainer.defaults.integer(forKey: tokenVersionKey) == currentTokenVersion,
           let data = KeychainStore.get(service: keychainService, account: sessionKey(account)),
           let saved = try? JSONDecoder().decode(AppleIDSessionToken.self, from: data) {
            token = saved
            state = .authenticated
            return
        }
        // 旧版令牌没有 Xcode 开发者服务令牌（会 401）：丢弃会话，保留密码，静默重登一次
        KeychainStore.delete(service: keychainService, account: sessionKey(account))
        state = .idle
        if storedPassword() != nil, guardStore.canAttempt(for: account, manual: false) {
            state = .authenticating
            Task { _ = await silentRelogin() }
        }
    }

    /// 切换活动账号：加载该账号的会话与团队（无会话时尝试静默重登）。
    func activate(appleID: String) {
        guard accounts.contains(where: { $0.appleID == appleID }) else { return }
        if case .twoFactor = state, let pendingAccount {
            // 已在该账号的双重认证流程中：不重复激活，避免打断验证码流程
            if pendingAccount == appleID { return }
            // 切到其他账号：先取消进行中的双重认证，避免验证码流程串到新账号
            cancelTwoFactor()
        }
        guard appleID != account || token == nil else { return }
        account = appleID
        persistAccounts()
        loadActiveSession()
        if token != nil {
            Task { await loadTeams() }
        }
    }

    func hasAccount(_ appleID: String) -> Bool {
        accounts.contains(where: { $0.appleID == appleID })
    }

    /// 删除账号：清掉其钥匙串会话、密码与签名身份；删的是活动账号时切到剩余第一个。
    func removeAccount(appleID: String) {
        // 双重认证进行中删账号：先取消，避免验证码流程残留到切换后的账号
        if case .twoFactor = state {
            cancelTwoFactor()
        }
        KeychainStore.delete(service: keychainService, account: sessionKey(appleID))
        KeychainStore.delete(service: keychainService, account: passwordKey(appleID))
        // 同步清除该账号的签名身份（开发证书与私钥），删号后不再残留可复用的签名材料
        SigningIdentityService().forget(appleID: appleID)
        accounts.removeAll { $0.appleID == appleID }
        // 熔断状态按账号保留：防止删号重加绕过登录暂停
        if account == appleID {
            account = accounts.first?.appleID ?? ""
            loadActiveSession()
            if token != nil { Task { await loadTeams() } }
        }
        persistAccounts()
        AppLog.info("auth", "已删除账号：\(appleID)")
    }

    private func persist(token: AppleIDSessionToken, password: String?, activate: Bool = true) {
        if let data = try? JSONEncoder().encode(token) {
            try? KeychainStore.set(data, service: keychainService, account: sessionKey(token.appleID))
        }
        if let password, let passwordData = password.data(using: .utf8) {
            try? KeychainStore.set(passwordData, service: keychainService, account: passwordKey(token.appleID))
        }
        if activate {
            account = token.appleID
        }
        if let index = accounts.firstIndex(where: { $0.appleID == token.appleID }) {
            // 仅当当前已加载的团队确实属于该账号时才更新 teamID，避免把上一账号的所选团队串进来；
            // 团队未加载时保留条目原有 teamID，loadTeams 成功后按所选团队回填。
            if teamsLoadedFor == token.appleID {
                accounts[index].teamID = selectedTeamID
            }
        } else {
            // 新账号：团队尚未加载，teamID 留空，loadTeams 成功后回填
            accounts.append(AccountEntry(appleID: token.appleID, teamID: ""))
        }
        persistAccounts()
        SharedContainer.defaults.set(currentTokenVersion, forKey: tokenVersionKey)
    }

    func storedPassword() -> String? {
        guard !account.isEmpty,
              let data = KeychainStore.get(service: keychainService, account: passwordKey(account)) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private func persistGuardStore() {
        if let data = try? JSONEncoder().encode(guardStore) {
            SharedContainer.defaults.set(data, forKey: guardStoreKey)
        }
    }

    // MARK: - Login

    func login(appleID: String, password: String) async {
        let trimmed = appleID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !password.isEmpty else {
            state = .failed("请输入 Apple ID 和密码。")
            return
        }
        guard !loginInFlight else { return }
        // 大小写不敏感匹配已有账号：命中沿用已有写法，不新建重复条目
        let target = Self.canonicalAppleID(input: appleID, existing: accounts.map(\.appleID))
        guardStore.pruneExpiredPause(for: target)
        guard guardStore.canAttempt(for: target, manual: true) else {
            state = .failed("登录尝试过于频繁，已暂停 \(pauseMinutes(for: target)) 分钟以保护账号。")
            return
        }
        // 登录成功前不切换活动账号：失败或取消时界面仍停留在原账号，不留幻影账号
        pendingAccount = target
        loginInFlight = true
        state = .authenticating
        defer { loginInFlight = false }
        do {
            let outcome = try await client.authenticate(appleID: target, password: password)
            switch outcome {
            case .authenticated(let sessionToken):
                guardStore.recordSuccess(for: target)
                finishLogin(token: sessionToken, password: password)
            case .needsTwoFactor(let challenge):
                // 需要 2FA 说明密码正确：不计入拒绝
                guardStore.recordSuccess(for: target)
                state = .twoFactor(challenge)
            }
        } catch {
            handleLoginFailure(error, target: target)
        }
    }

    /// 用钥匙串里的密码静默重登（后台续签会话过期时使用）。
    func silentRelogin() async -> Bool {
        guard !loginInFlight else { return token != nil }
        guard let password = storedPassword(), !account.isEmpty else { return false }
        let target = account
        guardStore.pruneExpiredPause(for: target)
        guard guardStore.canAttempt(for: target, manual: false) else {
            AppLog.warn("auth", "静默重登被熔断暂停（剩余 \(pauseMinutes(for: target)) 分钟）")
            return false
        }
        loginInFlight = true
        defer { loginInFlight = false }
        do {
            let outcome = try await client.authenticate(appleID: target, password: password)
            if case .authenticated(let sessionToken) = outcome {
                guardStore.recordSuccess(for: target)
                if account == target {
                    finishLogin(token: sessionToken, password: nil)
                } else {
                    // 静默重登期间用户已切换账号：只落盘新令牌，不抢回活动账号
                    persist(token: sessionToken, password: nil, activate: false)
                }
                return true
            }
            // 静默重登遇到 2FA：暂停静默尝试，等用户手动登录完成 2FA
            await client.reset()
            guardStore.recordFailure(for: target, .needsInteractive)
            state = .failed("需要重新进行双重认证，请手动登录。")
            AppLog.warn("auth", "静默重登需要双重认证，已暂停静默尝试")
            return false
        } catch {
            handleLoginFailure(error, target: target)
            return false
        }
    }

    /// 开发者服务返回 401/403 时的自愈：静默重登一次。成功返回 true。
    func refreshAfterUnauthorized() async -> Bool {
        AppLog.warn("auth", "开发者服务令牌失效，尝试静默重登")
        return await silentRelogin()
    }

    private func handleLoginFailure(_ error: Error, target: String) {
        let kind = AuthFailureKind.classify(error)
        guardStore.recordFailure(for: target, kind)
        if kind == .locked {
            // 锁号通常意味着密码已变更或账号被风控：删目标账号的已存密码，避免后台反复拿旧密码尝试
            KeychainStore.delete(service: keychainService, account: passwordKey(target))
            AppLog.error("auth", "账号被锁/限流，已删除已存密码并暂停登录 1 小时")
        } else {
            AppLog.error("auth", "登录失败（\(kind.storageKey)）：\(error.localizedDescription)")
        }
        if guardStore.remainingPause(for: target) > 0 {
            state = .failed("\(error.localizedDescription)（已暂停登录 \(pauseMinutes(for: target)) 分钟以保护账号）")
        } else {
            state = .failed(error.localizedDescription)
        }
        // 活动账号从未切换，无需恢复；只清掉本次登录的目标标记
        if pendingAccount == target {
            pendingAccount = nil
        }
    }

    private func finishLogin(token: AppleIDSessionToken, password: String?) {
        self.token = token
        teams = []
        teamsLoadedFor = nil
        persist(token: token, password: password)
        pendingAccount = nil
        // 所选团队回到该账号条目记录的值，避免上一账号的团队残留在界面与落盘中
        selectedTeamID = accounts.first(where: { $0.appleID == token.appleID })?.teamID ?? ""
        state = .authenticated
        teamLoadState = .idle
        Task { await loadTeams() }
    }

    // MARK: - Two-factor

    func requestTrustedDevicePush() async {
        do {
            try await client.requestTrustedDevicePush()
            twoFactorError = nil
        } catch {
            twoFactorError = error.localizedDescription
        }
    }

    func submitTrustedDeviceCode(_ code: String) async {
        do {
            let completion = try await client.submitTrustedDeviceCode(code)
            twoFactorError = nil
            guardStore.recordSuccess(for: completion.token.appleID)
            finishLogin(token: completion.token, password: completion.password)
        } catch {
            // 验证码错误（-21669）等留在 2FA 流程内重试；其余错误也保留挑战上下文。
            twoFactorError = error.localizedDescription
        }
    }

    func requestSMS(phoneID: Int) async {
        do {
            try await client.requestSMS(to: phoneID)
            twoFactorError = nil
        } catch {
            twoFactorError = error.localizedDescription
        }
    }

    func submitSMSCode(_ code: String, phoneID: Int) async {
        do {
            let completion = try await client.submitSMSCode(code, phoneID: phoneID)
            twoFactorError = nil
            guardStore.recordSuccess(for: completion.token.appleID)
            finishLogin(token: completion.token, password: completion.password)
        } catch {
            twoFactorError = error.localizedDescription
        }
    }

    func cancelTwoFactor() {
        twoFactorError = nil
        pendingAccount = nil
        Task { await client.reset() }
        // 活动账号在登录成功前从未切换，取消后直接回到其原有状态
        state = token != nil ? .authenticated : .idle
    }

    // MARK: - Teams

    func loadTeams() async {
        guard let token else {
            teamLoadState = .idle
            return
        }
        let requestAccount = account
        // 同一账号已有在途请求时不重复发起；账号已切换时允许新账号发起自己的请求，
        // 旧请求的结果由下方序号与账号校验丢弃。
        guard teamsLoadingFor != requestAccount else { return }
        teamsRequestSerial += 1
        let serial = teamsRequestSerial
        teamsLoadingFor = requestAccount
        teamLoadState = .loading
        defer { if teamsRequestSerial == serial { teamsLoadingFor = nil } }
        do {
            let loaded = try await listTeamsWithRetry(token: token)
            // 结果回来时若已切换账号或已有更新的请求，丢弃结果，避免旧账号团队串到新账号。
            // 令牌可能已被静默重登刷新（同账号），故按账号校验而非令牌相等。
            guard serial == teamsRequestSerial, account == requestAccount, self.token?.appleID == requestAccount else { return }
            teams = loaded
            teamsLoadedFor = requestAccount
            if selectedTeamID.isEmpty || !loaded.contains(where: { $0.teamID == selectedTeamID }) {
                let preferred = accounts.first(where: { $0.appleID == account })?.teamID ?? ""
                selectedTeamID = loaded.first(where: { $0.teamID == preferred })?.teamID ?? loaded.first?.teamID ?? ""
            }
            teamLoadState = loaded.isEmpty ? .empty : .loaded
        } catch {
            guard serial == teamsRequestSerial, account == requestAccount else { return }
            teamLoadState = .failed(error.localizedDescription)
        }
    }

    private func listTeamsWithRetry(token: AppleIDSessionToken) async throws -> [DeveloperTeam] {
        do {
            return try await makeDeveloperClient(token: token).listTeams()
        } catch DeveloperServicesError.unauthorized {
            guard await refreshAfterUnauthorized(), let refreshed = self.token else {
                throw DeveloperServicesError.unauthorized
            }
            return try await makeDeveloperClient(token: refreshed).listTeams()
        }
    }

    func makeDeveloperClient(token override: AppleIDSessionToken? = nil) -> DeveloperServicesClient {
        let active = override ?? token ?? AppleIDSessionToken(appleID: account, dsid: "", authToken: "", adsid: "", gsIdmsToken: "", accountName: account, createdAt: Date())
        let clientID = SharedContainer.defaults.string(forKey: "gs.clientID") ?? ""
        return DeveloperServicesClient(session: active, anisette: anisette, clientID: clientID)
    }

    // MARK: - Sign out

    func signOut() {
        KeychainStore.delete(service: keychainService, account: sessionKey(account))
        KeychainStore.delete(service: keychainService, account: passwordKey(account))
        token = nil
        teams = []
        teamsLoadedFor = nil
        teamsLoadingFor = nil
        teamsRequestSerial += 1 // 作废在途的团队请求结果
        pendingAccount = nil
        state = .idle
        teamLoadState = .idle
        Task { await client.reset() }
        AppLog.info("auth", "已退出登录")
    }
}
