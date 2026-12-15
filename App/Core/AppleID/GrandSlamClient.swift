import Foundation
import CryptoKit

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
/// 请求体为封装 XML plist：init 发送 `A2k/u/ps`，complete 发送 `M1/c/u`，两步均带 CPD；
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

    /// GrandSlam 使用 SRP 双向证明；密码只用于本地派生，不会放入网络请求。
    func authenticate(appleID: String, password: String) async throws -> AuthenticationOutcome {
        let headers = try await currentAnisette()
        guard let srp = ls_srp_create() else {
            throw AppleAuthError.protocolError("当前构建未包含 OpenSSL SRP 支持，无法安全登录。")
        }
        defer { ls_srp_destroy(srp) }

        var a2kBytes = [UInt8](repeating: 0, count: 256)
        var a2kLength = 0
        let didStart = a2kBytes.withUnsafeMutableBufferPointer { buffer in
            ls_srp_begin(srp, buffer.baseAddress, buffer.count, &a2kLength)
        }
        guard didStart == 1, (1...a2kBytes.count).contains(a2kLength) else {
            throw AppleAuthError.protocolError("无法初始化 GrandSlam SRP 临时密钥。")
        }

        let initResponse = try await post(path: "/grandslam/GsService2",
                                          body: ["A2k": Data(a2kBytes.prefix(a2kLength)),
                                                 "o": "init",
                                                 "u": appleID,
                                                 "ps": ["s2k", "s2k_fo"],
                                                 "cpd": initialCPD(anisette: headers)],
                                          anisette: headers)
        try assertNoError(initResponse)

        guard let salt = initResponse["s"] as? Data,
              let serverB = initResponse["B"] as? Data,
              let challenge = initResponse["c"] as? String,
              let protocolName = initResponse["sp"] as? String,
              let iterations = initResponse.intValue("i"),
              !salt.isEmpty, !serverB.isEmpty, !challenge.isEmpty else {
            throw AppleAuthError.protocolError("GrandSlam init 响应缺少 SRP 挑战字段（s、B、c、sp、i）。")
        }

        let proof = try makeSRPProof(context: srp,
                                     appleID: appleID,
                                     password: password,
                                     protocolName: protocolName,
                                     salt: salt,
                                     iterations: iterations,
                                     serverB: serverB)
        let completeResponse = try await post(path: "/grandslam/GsService2",
                                              body: ["M1": proof,
                                                     "c": challenge,
                                                     "o": "complete",
                                                     "u": appleID,
                                                     "cpd": initialCPD(anisette: headers)],
                                              anisette: headers)
        let completionStatus = completeResponse.dictionary("Status")
        let completionCode = completeResponse.int("ec", default: completionStatus.int("ec", default: 0))
        if completionCode != 0 && completionCode != -20230 && completionCode != 1 {
            try assertNoError(completeResponse)
        }

        guard let serverM2 = completeResponse["M2"] as? Data else {
            throw AppleAuthError.protocolError("GrandSlam complete 响应缺少服务端证明 M2。")
        }
        let verifiedM2 = serverM2.withUnsafeBytes { bytes in
            ls_srp_verify_m2(srp, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
        }
        guard verifiedM2 == 1 else {
            throw AppleAuthError.protocolError("GrandSlam 服务端证明 M2 校验失败，已拒绝建立会话。")
        }

        guard let encryptedSPD = completeResponse["spd"] as? Data, !encryptedSPD.isEmpty else {
            throw AppleAuthError.protocolError("SRP 已通过，但响应缺少加密的会话数据 spd。")
        }
        var plaintextSPD = [UInt8](repeating: 0, count: encryptedSPD.count + 32)
        var plaintextLength = 0
        let decrypted = encryptedSPD.withUnsafeBytes { ciphertext in
            plaintextSPD.withUnsafeMutableBufferPointer { plaintext in
                ls_srp_decrypt_spd(srp,
                                   ciphertext.bindMemory(to: UInt8.self).baseAddress,
                                   ciphertext.count,
                                   plaintext.baseAddress,
                                   plaintext.count,
                                   &plaintextLength)
            }
        }
        guard decrypted == 1, (1...plaintextSPD.count).contains(plaintextLength) else {
            throw AppleAuthError.protocolError("SRP 已通过，但解密会话数据 spd 失败。")
        }
        let spdData = Data(plaintextSPD.prefix(plaintextLength))
        for index in plaintextSPD.indices { plaintextSPD[index] = 0 }
        guard let spd = try? PropertyListSerialization.propertyList(from: spdData, format: nil) as? [String: Any] else {
            throw AppleAuthError.protocolError("SRP 已通过，但解密后的 spd 不是 plist 字典。")
        }
        let statusBlock = completeResponse.dictionary("Status")
        let adsid = (spd["adsid"] as? String) ?? ""
        let gsToken = (spd["GsIdmsToken"] as? String) ?? ""

        // AltSign 语义：Status.au == trustedDeviceSecondaryAuth 表示需要双重认证
        if (statusBlock["au"] as? String) == "trustedDeviceSecondaryAuth" {
            pending = Pending(appleID: appleID, adsid: adsid, gsIdmsToken: gsToken)
            let phones = parsePhoneNumbers(statusBlock["trustedPhoneNumbers"])
            let trustedCount = statusBlock.int("trustedDeviceCount", default: phones.isEmpty ? 1 : 0)
            return .needsTwoFactor(TwoFactorChallenge(adsid: adsid,
                                                      gsIdmsToken: gsToken,
                                                      trustedDeviceCount: max(trustedCount, 1),
                                                      trustedPhoneNumbers: phones))
        }

        guard !adsid.isEmpty, !gsToken.isEmpty else {
            throw AppleAuthError.protocolError("解密后的 spd 缺少 adsid / GsIdmsToken。")
        }
        guard let sk = spd["sk"] as? Data, !sk.isEmpty,
              let challenge = spd["c"] as? Data, !challenge.isEmpty else {
            throw AppleAuthError.protocolError("解密后的 spd 缺少 sk / c，无法申请开发者服务令牌。")
        }

        // 用 spd 里的 sk / c 向 GrandSlam 申请 Xcode 开发者服务令牌（com.apple.gs.xcode.auth）
        let appToken = try await fetchXcodeAppToken(sk: sk,
                                                    adsid: adsid,
                                                    gsIdmsToken: gsToken,
                                                    challenge: challenge,
                                                    anisette: headers)
        pending = nil
        return .authenticated(AppleIDSessionToken(appleID: appleID,
                                                  dsid: adsid,
                                                  authToken: appToken,
                                                  adsid: adsid,
                                                  gsIdmsToken: gsToken,
                                                  accountName: (spd["acname"] as? String) ?? appleID,
                                                  createdAt: Date()))
    }

    // MARK: - 开发者服务令牌（apptokens）

    private static let xcodeAppIdentifier = "com.apple.gs.xcode.auth"

    /// GrandSlam apptokens 流程：
    /// checksum = HMAC-SHA256(key = spd.sk, data = "apptokens" + adsid + app)
    /// 请求 { o: apptokens, u: adsid, app: [app], c: spd.c, t: GsIdmsToken, checksum, cpd }
    /// 响应 et = "XYZ" + 16 字节 IV + AES-256-GCM(密文) + 16 字节 tag，密钥为 spd.sk，
    /// 解密后 plist 的 t[app].token 即 X-Apple-GS-Token。
    private func fetchXcodeAppToken(sk: Data,
                                    adsid: String,
                                    gsIdmsToken: String,
                                    challenge: Data,
                                    anisette: AnisetteHeaders) async throws -> String {
        let app = Self.xcodeAppIdentifier
        let checksum = Self.hmacSHA256(key: sk,
                                       data: Data("apptokens".utf8) + Data(adsid.utf8) + Data(app.utf8))
        let request: [String: Any] = [
            "u": adsid,
            "app": [app],
            "c": challenge,
            "t": gsIdmsToken,
            "checksum": checksum,
            "cpd": initialCPD(anisette: anisette),
            "o": "apptokens"
        ]
        let response = try await post(path: "/grandslam/GsService2", body: request, anisette: anisette)
        let status = response.dictionary("Status")
        let ec = response.int("ec", default: status.int("ec", default: 0))
        guard ec == 0 else {
            let em = (response["em"] as? String) ?? (status["em"] as? String) ?? ""
            throw AppleAuthError.server(code: ec, message: em.isEmpty ? "申请开发者服务令牌失败" : em)
        }
        guard let encrypted = response["et"] as? Data, !encrypted.isEmpty else {
            throw AppleAuthError.protocolError("apptokens 响应缺少加密令牌 et。")
        }
        guard let plaintext = Self.aesGCMDecrypt(key: sk, blob: encrypted) else {
            throw AppleAuthError.protocolError("解密开发者服务令牌失败（et 格式或密钥不匹配）。")
        }
        guard let plist = try? PropertyListSerialization.propertyList(from: plaintext, format: nil) as? [String: Any],
              let tokenBlock = (plist["t"] as? [String: Any])?[app] as? [String: Any],
              let token = tokenBlock["token"] as? String, !token.isEmpty else {
            throw AppleAuthError.protocolError("开发者服务令牌内容格式异常。")
        }
        return token
    }

    private static func hmacSHA256(key: Data, data: Data) -> Data {
        let mac = HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key))
        return Data(mac)
    }

    private static func aesGCMDecrypt(key: Data, blob: Data) -> Data? {
        var output = [UInt8](repeating: 0, count: max(blob.count, 64))
        var outputLength = 0
        let ok: Int32 = key.withUnsafeBytes { keyBytes in
            blob.withUnsafeBytes { blobBytes in
                output.withUnsafeMutableBufferPointer { out in
                    ls_aes_gcm_decrypt(keyBytes.bindMemory(to: UInt8.self).baseAddress, key.count,
                                       blobBytes.bindMemory(to: UInt8.self).baseAddress, blob.count,
                                       out.baseAddress, out.count, &outputLength)
                }
            }
        }
        guard ok == 1, outputLength > 0, outputLength <= output.count else { return nil }
        return Data(output.prefix(outputLength))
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

    private func makeSRPProof(context: UnsafeMutableRawPointer,
                              appleID: String,
                              password: String,
                              protocolName: String,
                              salt: Data,
                              iterations: Int,
                              serverB: Data) throws -> Data {
        guard iterations > 0, iterations <= 1_000_000 else {
            throw AppleAuthError.protocolError("GrandSlam 返回无效的 SRP 迭代次数。")
        }
        let usernameData = Data(appleID.utf8)
        let passwordData = Data(password.utf8)
        let protocolData = Data(protocolName.utf8)
        var m1 = [UInt8](repeating: 0, count: 32)
        let result = usernameData.withUnsafeBytes { username in
            passwordData.withUnsafeBytes { passwordBytes in
                protocolData.withUnsafeBytes { protocolBytes in
                    salt.withUnsafeBytes { saltBytes in
                        serverB.withUnsafeBytes { serverBytes in
                            m1.withUnsafeMutableBufferPointer { proof in
                                ls_srp_process_challenge(context,
                                                        username.bindMemory(to: UInt8.self).baseAddress,
                                                        username.count,
                                                        passwordBytes.bindMemory(to: UInt8.self).baseAddress,
                                                        passwordBytes.count,
                                                        protocolBytes.bindMemory(to: UInt8.self).baseAddress,
                                                        protocolBytes.count,
                                                        saltBytes.bindMemory(to: UInt8.self).baseAddress,
                                                        saltBytes.count,
                                                        Int32(iterations),
                                                        serverBytes.bindMemory(to: UInt8.self).baseAddress,
                                                        serverBytes.count,
                                                        proof.baseAddress,
                                                        proof.count)
                            }
                        }
                    }
                }
            }
        }
        guard result == 1 else {
            throw AppleAuthError.protocolError("GrandSlam SRP 挑战参数无效或 proof 计算失败。")
        }
        return Data(m1)
    }

    // MARK: CPD builders

    private func clientInfo() -> [String: Any] {
        ["AppleIDClientIdentifier": clientID, "ClientVersion": "1.0"]
    }

    private func initialCPD(anisette: AnisetteHeaders) -> [String: Any] {
        var cpd: [String: Any] = [
            "bootstrap": true,
            "icscrec": true,
            "pbe": false,
            "prkgen": true,
            "svct": "iCloud",
            "AppleIDClientIdentifier": clientID,
            "loc": Locale.current.identifier,
            "X-Apple-Locale": Locale.current.identifier,
            "X-Apple-I-TimeZone": TimeZone.current.abbreviation() ?? "GMT",
            "X-Apple-I-MD": anisette.oneTimePassword,
            "X-Apple-I-MD-M": anisette.machineID,
            "X-Apple-I-MD-RINFO": Int(anisette.routingInfo) ?? 0,
            "X-Mme-Device-Id": anisette.deviceUniqueIdentifier,
            "X-Apple-I-SRL-NO": anisette.serialNumber.isEmpty ? "0" : anisette.serialNumber
        ]
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        cpd["X-Apple-I-Client-Time"] = formatter.string(from: Date())
        if !anisette.localUserID.isEmpty {
            cpd["X-Apple-I-MD-LU"] = anisette.localUserID
        }
        return cpd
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
        let tokenBlock = spd.dictionary("Token")
        let serviceTokens = tokenBlock.dictionary("t")
        let appleIDToken = serviceTokens.dictionary("com.apple.gs.appleid.auth")
        let dsid = (status["dsid"] as? String)
            ?? (spd["dsid"] as? String)
            ?? (spd["DsPrsId"] as? String)
            ?? adsid
        let authToken = (status["authToken"] as? String)
            ?? (spd["authToken"] as? String)
            ?? (appleIDToken["token"] as? String)
            ?? gsToken
        let accountName = (status["appleId"] as? String)
            ?? (status["accountName"] as? String)
            ?? (spd["acname"] as? String)
            ?? appleID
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
        request.setValue("text/x-xml-plist", forHTTPHeaderField: "Content-Type")
        request.setValue("*/*", forHTTPHeaderField: "Accept")
        request.setValue("1.0", forHTTPHeaderField: "X-Apple-I-Request-Context")
        request.setValue("akd/1.0 CFNetwork/978.0.7 Darwin/18.7.0", forHTTPHeaderField: "User-Agent")
        anisette.apply(to: &request)
        let requestBody: [String: Any]
        if path == "/grandslam/GsService2" {
            requestBody = ["Header": ["Version": "1.0.1"], "Request": body]
        } else {
            requestBody = body
        }
        request.httpBody = try PropertyListSerialization.data(fromPropertyList: requestBody, format: .xml, options: 0)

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
        guard let decoded = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            let contentType = http.value(forHTTPHeaderField: "Content-Type") ?? "未提供"
            let destination = http.url.map { "\($0.host ?? "未知主机")\($0.path)" } ?? path
            let operation = body["o"] as? String ?? "请求"
            let kind = Self.responseKind(data)
            throw AppleAuthError.protocolError("GrandSlam \(operation) 响应不是 plist（HTTP \(http.statusCode)，Content-Type: \(contentType)，\(data.count) 字节，类型: \(kind)，目标: \(destination)）。未记录响应正文。")
        }
        if path == "/grandslam/GsService2" {
            guard let responseBody = decoded["Response"] as? [String: Any] else {
                throw AppleAuthError.protocolError("GrandSlam plist 缺少 Response 字典封装。")
            }
            return responseBody
        }
        return decoded
    }

    private static func responseKind(_ data: Data) -> String {
        guard !data.isEmpty else { return "空响应" }
        if data.starts(with: Data("bplist00".utf8)) { return "二进制 plist" }
        let prefix = String(decoding: data.prefix(256), as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        if prefix.hasPrefix("<?xml") || prefix.hasPrefix("<plist") { return "XML" }
        if prefix.hasPrefix("<!doctype html") || prefix.hasPrefix("<html") { return "HTML" }
        if prefix.hasPrefix("{") || prefix.hasPrefix("[") { return "JSON" }
        if prefix.hasPrefix("<") { return "XML/HTML" }
        return "未知格式"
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
