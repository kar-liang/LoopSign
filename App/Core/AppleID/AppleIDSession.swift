import Foundation
import Observation

/// Apple ID 登录会话：封装 GrandSlam 登录、双重认证、团队列表，并把凭据落到钥匙串。
/// 密码与登录会话都保存在本机钥匙串（仅本机、首次解锁后可读），供后台自动续签静默重登。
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
    private(set) var teamLoadState: TeamLoadState = .idle
    private(set) var account: String = ""
    private(set) var token: AppleIDSessionToken?
    private(set) var teams: [DeveloperTeam] = []
    private var isLoadingTeams = false
    var selectedTeamID: String = "" {
        didSet { SharedContainer.defaults.set(selectedTeamID, forKey: "appleid.team") }
    }

    private let anisette: AnisetteVault
    private let client: GrandSlamClient
    private let keychainService = "com.loopsign.appleid"
    private let tokenVersionKey = "appleid.tokenVersion"
    /// 2 = SRP 登录 + apptokens 换取的 Xcode 开发者服务令牌（0.1.2 及以前存的是旧格式，需丢弃重登）
    private let currentTokenVersion = 2

    init(anisette: AnisetteVault) {
        self.anisette = anisette
        self.client = GrandSlamClient(anisette: anisette)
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

    // MARK: - Session restore

    private func restore() {
        account = SharedContainer.defaults.string(forKey: "appleid.account") ?? ""
        selectedTeamID = SharedContainer.defaults.string(forKey: "appleid.team") ?? ""
        if SharedContainer.defaults.integer(forKey: tokenVersionKey) == currentTokenVersion,
           let data = KeychainStore.get(service: keychainService, account: "session"),
           let saved = try? JSONDecoder().decode(AppleIDSessionToken.self, from: data) {
            token = saved
            if !saved.appleID.isEmpty { account = saved.appleID }
            state = .authenticated
            return
        }
        // 旧版令牌没有 Xcode 开发者服务令牌（会 401）：丢弃会话，保留密码，静默重登一次
        KeychainStore.delete(service: keychainService, account: "session")
        if !account.isEmpty, storedPassword() != nil {
            state = .authenticating
            Task { _ = await silentRelogin() }
        }
    }

    private func persist(token: AppleIDSessionToken, password: String?) {
        if let data = try? JSONEncoder().encode(token) {
            try? KeychainStore.set(data, service: keychainService, account: "session")
        }
        if let password, let passwordData = password.data(using: .utf8) {
            try? KeychainStore.set(passwordData, service: keychainService, account: "password")
        }
        SharedContainer.defaults.set(token.appleID, forKey: "appleid.account")
        SharedContainer.defaults.set(currentTokenVersion, forKey: tokenVersionKey)
    }

    func storedPassword() -> String? {
        guard let data = KeychainStore.get(service: keychainService, account: "password") else { return nil }
        return String(data: data, encoding: .utf8)
    }

    // MARK: - Login

    func login(appleID: String, password: String) async {
        let trimmed = appleID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !password.isEmpty else {
            state = .failed("请输入 Apple ID 和密码。")
            return
        }
        account = trimmed
        state = .authenticating
        do {
            let outcome = try await client.authenticate(appleID: trimmed, password: password)
            switch outcome {
            case .authenticated(let sessionToken):
                finishLogin(token: sessionToken, password: password)
            case .needsTwoFactor(let challenge):
                state = .twoFactor(challenge)
            }
        } catch {
            state = .failed(error.localizedDescription)
        }
    }

    /// 用钥匙串里的密码静默重登（后台续签会话过期时使用）。
    func silentRelogin() async -> Bool {
        guard let password = storedPassword(), !account.isEmpty else { return false }
        do {
            let outcome = try await client.authenticate(appleID: account, password: password)
            if case .authenticated(let sessionToken) = outcome {
                finishLogin(token: sessionToken, password: nil)
                return true
            }
            state = .failed("需要重新进行双重认证。")
            return false
        } catch {
            state = .failed(error.localizedDescription)
            return false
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
        } catch {
            state = .failed(error.localizedDescription)
        }
    }

    func submitTrustedDeviceCode(_ code: String) async {
        do {
            let sessionToken = try await client.submitTrustedDeviceCode(code)
            finishLogin(token: sessionToken, password: nil)
        } catch {
            state = .failed(error.localizedDescription)
        }
    }

    func requestSMS(phoneID: Int) async {
        do {
            try await client.requestSMS(to: phoneID)
        } catch {
            state = .failed(error.localizedDescription)
        }
    }

    func submitSMSCode(_ code: String, phoneID: Int) async {
        do {
            let sessionToken = try await client.submitSMSCode(code, phoneID: phoneID)
            finishLogin(token: sessionToken, password: nil)
        } catch {
            state = .failed(error.localizedDescription)
        }
    }

    func cancelTwoFactor() {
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
        let developer = makeDeveloperClient(token: token)
        do {
            let loaded = try await developer.listTeams()
            guard self.token == token else { return }
            teams = loaded
            if selectedTeamID.isEmpty || !loaded.contains(where: { $0.teamID == selectedTeamID }) {
                let preferred = SharedContainer.defaults.string(forKey: "appleid.team") ?? ""
                selectedTeamID = loaded.first(where: { $0.teamID == preferred })?.teamID ?? loaded.first?.teamID ?? ""
            }
            teamLoadState = loaded.isEmpty ? .empty : .loaded
        } catch {
            guard self.token == token else { return }
            teamLoadState = .failed(error.localizedDescription)
        }
    }

    func makeDeveloperClient(token override: AppleIDSessionToken? = nil) -> DeveloperServicesClient {
        let active = override ?? token ?? AppleIDSessionToken(appleID: account, dsid: "", authToken: "", adsid: "", gsIdmsToken: "", accountName: account, createdAt: Date())
        let clientID = SharedContainer.defaults.string(forKey: "gs.clientID") ?? ""
        return DeveloperServicesClient(session: active, anisette: anisette, clientID: clientID)
    }

    // MARK: - Sign out

    func signOut() {
        KeychainStore.delete(service: keychainService, account: "session")
        KeychainStore.delete(service: keychainService, account: "password")
        SharedContainer.defaults.removeObject(forKey: "appleid.account")
        token = nil
        teams = []
        selectedTeamID = ""
        state = .idle
        teamLoadState = .idle
        SharedContainer.defaults.removeObject(forKey: tokenVersionKey)
        Task { await client.reset() }
    }
}
