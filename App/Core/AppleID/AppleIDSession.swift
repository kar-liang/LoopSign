import Foundation
import Observation

/// Apple ID 登录会话：封装 GrandSlam 登录、双重认证、团队列表，并把凭据落到钥匙串。
/// 密码与登录会话都保存在本机钥匙串（仅本机、首次解锁后可读），供后台自动续签静默重登。
///
/// 防锁号：所有登录尝试（手动/静默）都经过 LoginGuard 熔断——拒绝 2 次暂停 15 分钟，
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
    private var isLoadingTeams = false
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
    private let guardKey = "appleid.loginGuard"
    /// 2 = SRP 登录 + apptokens 换取的 Xcode 开发者服务令牌（0.1.2 及以前存的是旧格式，需丢弃重登）
    private let currentTokenVersion = 2
    private var loginGuard: LoginGuard {
        didSet { persistGuard() }
    }

    init(anisette: AnisetteVault) {
        self.anisette = anisette
        self.client = GrandSlamClient(anisette: anisette)
        if let data = SharedContainer.defaults.data(forKey: guardKey),
           let decoded = try? JSONDecoder().decode(LoginGuard.self, from: data) {
            self.loginGuard = decoded
        } else {
            self.loginGuard = LoginGuard()
        }
        restore()
        if token != nil {
            Task { await loadTeams() }
        }
    }

    var isAuthenticated: Bool { token != nil }
    var isBusy: Bool { state == .authenticating }

    var selectedTeam: DeveloperTeam? {
        teams.first { $0.teamID == selectedTeamID } ?? teams.first
    }

    /// 当前登录暂停剩余分钟数（0 表示未暂停），供界面提示。
    var loginPauseMinutes: Int {
        let remaining = loginGuard.remainingPause()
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
        if let data = SharedContainer.defaults.data(forKey: "appleid.accounts"),
           let decoded = try? JSONDecoder().decode([AccountEntry].self, from: data) {
            accounts = decoded
        }
        // 单账号旧版迁移：把旧钥匙串条目搬到按账号命名的键下
        if accounts.isEmpty {
            let legacy = SharedContainer.defaults.string(forKey: "appleid.account") ?? ""
            if !legacy.isEmpty {
                if let data = KeychainStore.get(service: keychainService, account: "session") {
                    try? KeychainStore.set(data, service: keychainService, account: sessionKey(legacy))
                }
                if let data = KeychainStore.get(service: keychainService, account: "password") {
                    try? KeychainStore.set(data, service: keychainService, account: passwordKey(legacy))
                }
                accounts = [AccountEntry(appleID: legacy,
                                         teamID: SharedContainer.defaults.string(forKey: "appleid.team") ?? "")]
            }
        }
        let active = SharedContainer.defaults.string(forKey: "appleid.active") ?? ""
        account = accounts.contains(where: { $0.appleID == active }) ? active : (accounts.first?.appleID ?? "")
        loadActiveSession()
    }

    private func loadActiveSession() {
        token = nil
        teams = []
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
        if storedPassword() != nil, loginGuard.canAttempt(manual: false) {
            state = .authenticating
            Task { _ = await silentRelogin() }
        }
    }

    /// 切换活动账号：加载该账号的会话与团队（无会话时尝试静默重登）。
    func activate(appleID: String) {
        guard accounts.contains(where: { $0.appleID == appleID }) else { return }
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

    /// 删除账号：清掉其钥匙串会话与密码；删的是活动账号时切到剩余第一个。
    func removeAccount(appleID: String) {
        KeychainStore.delete(service: keychainService, account: sessionKey(appleID))
        KeychainStore.delete(service: keychainService, account: passwordKey(appleID))
        accounts.removeAll { $0.appleID == appleID }
        if account == appleID {
            account = accounts.first?.appleID ?? ""
            loadActiveSession()
            if token != nil { Task { await loadTeams() } }
        }
        persistAccounts()
        AppLog.info("auth", "已删除账号：\(appleID)")
    }

    private func persist(token: AppleIDSessionToken, password: String?) {
        if let data = try? JSONEncoder().encode(token) {
            try? KeychainStore.set(data, service: keychainService, account: sessionKey(token.appleID))
        }
        if let password, let passwordData = password.data(using: .utf8) {
            try? KeychainStore.set(passwordData, service: keychainService, account: passwordKey(token.appleID))
        }
        account = token.appleID
        if let index = accounts.firstIndex(where: { $0.appleID == token.appleID }) {
            accounts[index].teamID = selectedTeamID
        } else {
            accounts.append(AccountEntry(appleID: token.appleID, teamID: selectedTeamID))
        }
        persistAccounts()
        SharedContainer.defaults.set(currentTokenVersion, forKey: tokenVersionKey)
    }

    func storedPassword() -> String? {
        guard !account.isEmpty,
              let data = KeychainStore.get(service: keychainService, account: passwordKey(account)) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private func persistGuard() {
        if let data = try? JSONEncoder().encode(loginGuard) {
            SharedContainer.defaults.set(data, forKey: guardKey)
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
        loginGuard.pruneExpiredPause()
        guard loginGuard.canAttempt(manual: true) else {
            state = .failed("登录尝试过于频繁，已暂停 \(loginPauseMinutes) 分钟以保护账号。")
            return
        }
        account = trimmed
        loginInFlight = true
        state = .authenticating
        defer { loginInFlight = false }
        do {
            let outcome = try await client.authenticate(appleID: trimmed, password: password)
            switch outcome {
            case .authenticated(let sessionToken):
                loginGuard.recordSuccess()
                finishLogin(token: sessionToken, password: password)
            case .needsTwoFactor(let challenge):
                // 需要 2FA 说明密码正确：不计入拒绝
                loginGuard.recordSuccess()
                state = .twoFactor(challenge)
            }
        } catch {
            handleLoginFailure(error)
        }
    }

    /// 用钥匙串里的密码静默重登（后台续签会话过期时使用）。
    func silentRelogin() async -> Bool {
        guard !loginInFlight else { return token != nil }
        guard let password = storedPassword(), !account.isEmpty else { return false }
        loginGuard.pruneExpiredPause()
        guard loginGuard.canAttempt(manual: false) else {
            AppLog.warn("auth", "静默重登被熔断暂停（剩余 \(loginPauseMinutes) 分钟）")
            return false
        }
        loginInFlight = true
        defer { loginInFlight = false }
        do {
            let outcome = try await client.authenticate(appleID: account, password: password)
            if case .authenticated(let sessionToken) = outcome {
                loginGuard.recordSuccess()
                finishLogin(token: sessionToken, password: nil)
                return true
            }
            // 静默重登遇到 2FA：暂停静默尝试，等用户手动登录完成 2FA
            await client.reset()
            loginGuard.recordFailure(.needsInteractive)
            state = .failed("需要重新进行双重认证，请手动登录。")
            AppLog.warn("auth", "静默重登需要双重认证，已暂停静默尝试")
            return false
        } catch {
            handleLoginFailure(error)
            return false
        }
    }

    /// 开发者服务返回 401/403 时的自愈：静默重登一次。成功返回 true。
    func refreshAfterUnauthorized() async -> Bool {
        AppLog.warn("auth", "开发者服务令牌失效，尝试静默重登")
        return await silentRelogin()
    }

    private func handleLoginFailure(_ error: Error) {
        let kind = AuthFailureKind.classify(error)
        loginGuard.recordFailure(kind)
        if kind == .locked {
            // 锁号通常意味着密码已变更或账号被风控：删已存密码，避免后台反复拿旧密码尝试
            KeychainStore.delete(service: keychainService, account: passwordKey(account))
            AppLog.error("auth", "账号被锁/限流，已删除已存密码并暂停登录 1 小时")
        } else {
            AppLog.error("auth", "登录失败（\(kind.storageKey)）：\(error.localizedDescription)")
        }
        if loginGuard.remainingPause() > 0 {
            state = .failed("\(error.localizedDescription)（已暂停登录 \(loginPauseMinutes) 分钟以保护账号）")
        } else {
            state = .failed(error.localizedDescription)
        }
    }

    private func finishLogin(token: AppleIDSessionToken, password: String?) {
        self.token = token
        teams = []
        persist(token: token, password: password)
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
            loginGuard.recordSuccess()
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
            loginGuard.recordSuccess()
            finishLogin(token: completion.token, password: completion.password)
        } catch {
            twoFactorError = error.localizedDescription
        }
    }

    func cancelTwoFactor() {
        twoFactorError = nil
        Task { await client.reset() }
        state = token != nil ? .authenticated : .idle
    }

    // MARK: - Teams

    func loadTeams() async {
        guard let token else {
            teamLoadState = .idle
            return
        }
        guard !isLoadingTeams else { return }
        isLoadingTeams = true
        teamLoadState = .loading
        defer { isLoadingTeams = false }
        do {
            let loaded = try await listTeamsWithRetry(token: token)
            guard self.token == token || self.token != nil else { return }
            teams = loaded
            if selectedTeamID.isEmpty || !loaded.contains(where: { $0.teamID == selectedTeamID }) {
                let preferred = accounts.first(where: { $0.appleID == account })?.teamID ?? ""
                selectedTeamID = loaded.first(where: { $0.teamID == preferred })?.teamID ?? loaded.first?.teamID ?? ""
            }
            teamLoadState = loaded.isEmpty ? .empty : .loaded
        } catch {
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
        state = .idle
        teamLoadState = .idle
        Task { await client.reset() }
        AppLog.info("auth", "已退出登录")
    }
}
