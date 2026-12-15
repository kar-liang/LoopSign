import Foundation

// MARK: - Errors & models

enum AppleAuthError: LocalizedError {
    case invalidCredentials
    case anisetteUnavailable(String)
    case twoFactorNotStarted
    case server(code: Int, message: String)
    case protocolError(String)
    case network(String)

    var errorDescription: String? {
        switch self {
        case .invalidCredentials: return "Apple ID 或密码不正确。"
        case .anisetteUnavailable(let reason): return "无法获取 anisette 数据：\(reason)"
        case .twoFactorNotStarted: return "尚未开始双重认证流程。"
        case .server(let code, let message): return "Apple 返回错误（\(code)）：\(message)"
        case .protocolError(let message): return "响应解析失败：\(message)"
        case .network(let message): return "网络请求失败：\(message)"
        }
    }
}

struct TrustedPhoneNumber: Codable, Hashable, Sendable {
    let id: Int
    let number: String
    let pushMode: String?
}

struct TwoFactorChallenge: Equatable, Sendable {
    let adsid: String
    let gsIdmsToken: String
    let trustedDeviceCount: Int
    let trustedPhoneNumbers: [TrustedPhoneNumber]

    var canUseTrustedDevice: Bool { trustedDeviceCount > 0 }
    var canUseSMS: Bool { !trustedPhoneNumbers.isEmpty }
}

/// GrandSlam 登录成功后得到的会话凭据，供 developer services 使用。
struct AppleIDSessionToken: Codable, Equatable, Sendable {
    var appleID: String
    var dsid: String
    var authToken: String
    var adsid: String
    var gsIdmsToken: String
    var accountName: String?
    var createdAt: Date
}

enum AuthenticationOutcome: Sendable {
    case authenticated(AppleIDSessionToken)
    case needsTwoFactor(TwoFactorChallenge)
}

// MARK: - GrandSlam client

/// GrandSlam（gsa.apple.com）认证客户端：账号密码登录 + 双重认证（受信任设备推送 / 短信验证码）。
///
/// 请求体为 XML plist：`{ "o": "init" | "complete", "cpd": { ... } }`，
/// 每个请求都附带 anisette 头族（X-Apple-I-MD*）。
/// 说明：Apple 的私有认证协议会随系统版本变化，所有路径与字段集中在本文件，便于按实测响应校准。
actor GrandSlamClient {

    private let baseURL = URL(string: "https://gsa.apple.com")!
    private let anisette: AnisetteVault
    private let clientID: String

    private struct Pending {
        let appleID: String
        let adsid: String
        let gsIdmsToken: String
    }
    private var pending: Pending?

    init(anisette: AnisetteVault) {
        self.anisette = anisette
        if let existing = SharedContainer.defaults.string(forKey: "gs.clientID") {
            self.clientID = existing
        } else {
            let generated = UUID().uuidString
            SharedContainer.defaults.set(generated, forKey: "gs.clientID")
            self.clientID = generated
        }
    }

    // MARK: Public flow

    /// 第一步：账号 + 密码。可能直接成功，也可能返回双重认证挑战。
    func authenticate(appleID: String, password: String) async throws -> AuthenticationOutcome {
        let headers = try await currentAnisette()

        let initResponse = try await post(path: "/grandslam/GsService2",
                                          body: ["o": "init", "cpd": initialCPD(appleID: appleID)],
                                          anisette: headers)
        try assertNoError(initResponse)
        let spd = initResponse.dictionary("spd")
        guard let adsid = spd["adsid"] as? String, !adsid.isEmpty else {
            throw AppleAuthError.protocolError("init 响应缺少 adsid")
        }
        let gsToken = spd["GsIdmsToken"] as? String ?? ""
        pending = Pending(appleID: appleID, adsid: adsid, gsIdmsToken: gsToken)

        var completeCPD = baseCPD(appleID: appleID, adsid: adsid, gsToken: gsToken)
        completeCPD["password"] = password

        let completeResponse = try await post(path: "/grandslam/GsService2",
                                              body: ["o": "complete", "cpd": completeCPD],
                                              anisette: headers)
        return try interpret(completeResponse, appleID: appleID, adsid: adsid, gsToken: gsToken)
    }

    /// 请求向受信任设备推送验证码。
    func requestTrustedDevicePush() async throws {
        let state = try requirePending()
        let headers = try await currentAnisette()
        let response = try await post(path: "/auth/verify/trusteddevice",
                                      body: ["o": "init", "cpd": baseCPD(appleID: state.appleID, adsid: state.adsid, gsToken: state.gsIdmsToken)],
                                      anisette: headers)
        try assertNoError(response)
    }

    /// 提交受信任设备上显示的六位验证码。
    func submitTrustedDeviceCode(_ code: String) async throws -> AppleIDSessionToken {
        let state = try requirePending()
        let headers = try await currentAnisette()
        var cpd = baseCPD(appleID: state.appleID, adsid: state.adsid, gsToken: state.gsIdmsToken)
        cpd["securityCode"] = ["code": code]
        let response = try await post(path: "/auth/verify/trusteddevice/securitycode",
                                      body: ["o": "complete", "cpd": cpd],
                                      anisette: headers)
        return try finishTwoFactor(response, state: state)
    }

    /// 请求向指定受信任手机号发送短信验证码。
    func requestSMS(to phoneID: Int) async throws {
        let state = try requirePending()
        let headers = try await currentAnisette()
        var cpd = baseCPD(appleID: state.appleID, adsid: state.adsid, gsToken: state.gsIdmsToken)
        cpd["phoneNumber"] = ["id": phoneID]
        let response = try await post(path: "/auth/verify/phone",
                                      body: ["o": "init", "cpd": cpd],
                                      anisette: headers)
        try assertNoError(response)
    }

    /// 提交短信验证码。
    func submitSMSCode(_ code: String, phoneID: Int) async throws -> AppleIDSessionToken {
        let state = try requirePending()
        let headers = try await currentAnisette()
        var cpd = baseCPD(appleID: state.appleID, adsid: state.adsid, gsToken: state.gsIdmsToken)
        cpd["phoneNumber"] = ["id": phoneID]
        cpd["securityCode"] = ["code": code]
        let response = try await post(path: "/auth/verify/phone/securitycode",
                                      body: ["o": "complete", "cpd": cpd],
                                      anisette: headers)
        return try finishTwoFactor(response, state: state)
    }

    func reset() {
        pending = nil
    }

    // MARK: CPD builders

    private func clientInfo() -> [String: Any] {
        ["AppleIDClientIdentifier": clientID, "ClientVersion": "1.0"]
    }

    private func initialCPD(appleID: String) -> [String: Any] {
        ["AppleID": appleID, "ClientInfo": clientInfo()]
    }

    private func baseCPD(appleID: String, adsid: String, gsToken: String) -> [String: Any] {
        var cpd: [String: Any] = [
            "AppleID": appleID,
            "adsid": adsid,
            "ClientInfo": clientInfo()
        ]
        if !gsToken.isEmpty { cpd["GsIdmsToken"] = gsToken }
        return cpd
    }

    // MARK: Response interpretation

    private func interpret(_ response: [String: Any], appleID: String, adsid: String, gsToken: String) throws -> AuthenticationOutcome {
        let status = response.dictionary("Status")
        let ec = response.int("ec", default: status.int("ec", default: 0))
        let em = (response["em"] as? String) ?? (status["em"] as? String) ?? ""

        let phones = parsePhoneNumbers(status["trustedPhoneNumbers"])
        let trustedCount = status.int("trustedDeviceCount", default: 0)
        let needsTwoFactor = ec == 0 && (trustedCount > 0 || !phones.isEmpty)
            || ec == -20230 || ec == 1

        if needsTwoFactor {
            pending = Pending(appleID: appleID, adsid: adsid, gsIdmsToken: gsToken)
            return .needsTwoFactor(TwoFactorChallenge(adsid: adsid,
                                                      gsIdmsToken: gsToken,
                                                      trustedDeviceCount: trustedCount,
                                                      trustedPhoneNumbers: phones))
        }

        if ec != 0 {
            if ec == -20101 || ec == -22411 || ec == -22410 {
                throw AppleAuthError.invalidCredentials
            }
            throw AppleAuthError.server(code: ec, message: em)
        }

        let token = makeToken(appleID: appleID, response: response, status: status, adsid: adsid, gsToken: gsToken)
        pending = nil
        return .authenticated(token)
    }

    private func finishTwoFactor(_ response: [String: Any], state: Pending) throws -> AppleIDSessionToken {
        let status = response.dictionary("Status")
        let ec = response.int("ec", default: status.int("ec", default: 0))
        let em = (response["em"] as? String) ?? (status["em"] as? String) ?? ""
        if ec != 0 {
            throw AppleAuthError.server(code: ec, message: em.isEmpty ? "验证码校验失败" : em)
        }
        let token = makeToken(appleID: state.appleID, response: response, status: status, adsid: state.adsid, gsToken: state.gsIdmsToken)
        pending = nil
        return token
    }

    private func makeToken(appleID: String, response: [String: Any], status: [String: Any], adsid: String, gsToken: String) -> AppleIDSessionToken {
        let spd = response.dictionary("spd")
        let dsid = (status["dsid"] as? String) ?? (spd["dsid"] as? String) ?? adsid
        let authToken = (status["authToken"] as? String) ?? (spd["authToken"] as? String) ?? gsToken
        let accountName = (status["appleId"] as? String) ?? (status["accountName"] as? String) ?? appleID
        return AppleIDSessionToken(appleID: appleID,
                                   dsid: dsid,
                                   authToken: authToken,
                                   adsid: adsid,
                                   gsIdmsToken: gsToken,
                                   accountName: accountName,
                                   createdAt: Date())
    }

    private func parsePhoneNumbers(_ raw: Any?) -> [TrustedPhoneNumber] {
        guard let array = raw as? [[String: Any]] else { return [] }
        return array.compactMap { entry in
            guard let id = entry.intValue("id") else { return nil }
            let number = (entry["numberWithDialCode"] as? String)
                ?? (entry["number"] as? String)
                ?? ""
            return TrustedPhoneNumber(id: id, number: number, pushMode: entry["pushMode"] as? String)
        }
    }

    // MARK: Networking

    private func currentAnisette() async throws -> AnisetteHeaders {
        guard let headers = await anisette.current() else {
            let reason = (await anisette.lastError) ?? "本机 AuthKit 不可用"
            throw AppleAuthError.anisetteUnavailable(reason)
        }
        return headers
    }

    private func requirePending() throws -> Pending {
        guard let pending else { throw AppleAuthError.twoFactorNotStarted }
        return pending
    }

    private func post(path: String, body: [String: Any], anisette: AnisetteHeaders) async throws -> [String: Any] {
        guard let url = URL(string: path, relativeTo: baseURL) else {
            throw AppleAuthError.network("无效地址 \(path)")
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.timeoutInterval = 30
        request.setValue("text/xml", forHTTPHeaderField: "Content-Type")
        request.setValue("application/xml", forHTTPHeaderField: "Accept")
        request.setValue("1.0", forHTTPHeaderField: "X-Apple-I-Request-Context")
        anisette.apply(to: &request)
        request.httpBody = try PropertyListSerialization.data(fromPropertyList: body, format: .xml, options: 0)

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await URLSession.shared.data(for: request)
        } catch {
            throw AppleAuthError.network(error.localizedDescription)
        }
        guard let http = response as? HTTPURLResponse else {
            throw AppleAuthError.network("无 HTTP 响应")
        }
        guard (200..<500).contains(http.statusCode) else {
            throw AppleAuthError.network("HTTP \(http.statusCode)")
        }
        guard let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            throw AppleAuthError.protocolError("GrandSlam 响应不是 plist（HTTP \(http.statusCode)）")
        }
        return plist
    }

    private func assertNoError(_ response: [String: Any]) throws {
        let status = response.dictionary("Status")
        let ec = response.int("ec", default: status.int("ec", default: 0))
        guard ec == 0 else {
            let em = (response["em"] as? String) ?? (status["em"] as? String) ?? ""
            if ec == -20101 || ec == -22411 || ec == -22410 { throw AppleAuthError.invalidCredentials }
            throw AppleAuthError.server(code: ec, message: em)
        }
    }
}

// MARK: - Dictionary helpers

private extension Dictionary where Key == String, Value == Any {
    func dictionary(_ key: String) -> [String: Any] {
        self[key] as? [String: Any] ?? [:]
    }

    func intValue(_ key: String) -> Int? {
        if let value = self[key] as? Int { return value }
        if let number = self[key] as? NSNumber { return number.intValue }
        if let string = self[key] as? String { return Int(string) }
        return nil
    }

    func int(_ key: String, default defaultValue: Int) -> Int {
        intValue(key) ?? defaultValue
    }
}
