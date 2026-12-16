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
        case .invalidCredentials: return "Apple ID 或密码不正确（或 anisette 被拒）。"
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

/// 双重认证完成结果：会话令牌 + 本次登录用的密码（供上层持久化，支撑后台静默重登）。
struct TwoFactorCompletion: Sendable {
    let token: AppleIDSessionToken
    let password: String
}

// MARK: - GrandSlam client

/// GrandSlam（gsa.apple.com）认证客户端：账号密码登录 + 双重认证（受信任设备推送 / 短信验证码）。
///
/// 协议对齐 isideload：先拉 URL bag 取 gsService 地址；init/complete 的 anisette 只进 CPD，
/// HTTP 头使用与 ADI 类型一致的 client-info / User-Agent；init 遇 hsc 434 做 anisette resync 后重试一次；
/// 双重认证完成后用 spd 的 sk/c 补申请 Xcode 开发者服务令牌（apptokens），与直登路径一致。
/// 密码只用于本地 SRP 派生，不进入网络请求；Pending 中的密码/sk/c 仅存 actor 内存，流程结束即清除。
actor GrandSlamClient {

    private let baseURL = URL(string: "https://gsa.apple.com")!
    private let anisette: AnisetteVault
    private let clientID: String

    private struct Pending {
        let appleID: String
        let password: String
        let adsid: String
        let gsIdmsToken: String
        let sk: Data
        let challenge: Data
        let accountName: String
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
        pending = nil
        var headers = try await currentAnisette()
        AppLog.info("auth", "开始登录（anisette 来源 \(headers.source)，客户端类型 \(headers.clientInfoKind)）")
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
        // A2k 按 256 字节定宽发送（与 corecrypto/srp 库的线格式一致）。
        let a2k = Data(repeating: 0, count: 256 - a2kLength) + Data(a2kBytes.prefix(a2kLength))

        let initBody: [String: Any] = ["A2k": a2k,
                                       "o": "init",
                                       "u": appleID,
                                       "ps": ["s2k", "s2k_fo"],
                                       "cpd": cpd(anisette: headers)]
        var initResponse = try await gsPost(body: initBody, headers: headers)
        if let sim = Self.resyncSIM(from: initResponse) {
            AppLog.info("auth", "GrandSlam 要求 anisette resync（hsc 434）")
            guard let fresh = await anisette.resync(sim: sim) else {
                throw AppleAuthError.anisetteUnavailable("anisette resync 失败")
            }
            headers = fresh
            var retryBody = initBody
            retryBody["cpd"] = cpd(anisette: headers)
            initResponse = try await gsPost(body: retryBody, headers: headers)
        }
        try assertNoError(initResponse, stage: "init")

        guard let salt = initResponse["s"] as? Data,
              let serverB = initResponse["B"] as? Data,
              let challenge = initResponse["c"] as? String,
              let protocolName = initResponse["sp"] as? String,
              let iterations = initResponse.intValue("i"),
              !salt.isEmpty, !serverB.isEmpty, !challenge.isEmpty else {
            throw AppleAuthError.protocolError("GrandSlam init 响应缺少 SRP 挑战字段（s、B、c、sp、i）。")
        }
        AppLog.info("auth", "init 成功（sp=\(protocolName)，迭代 \(iterations)）")

        let proof = try makeSRPProof(context: srp,
                                     appleID: appleID,
                                     password: password,
                                     protocolName: protocolName,
                                     salt: salt,
                                     iterations: iterations,
                                     serverB: serverB)
        let completeResponse = try await gsPost(body: ["M1": proof,
                                                       "c": challenge,
                                                       "o": "complete",
                                                       "u": appleID,
                                                       "cpd": cpd(anisette: headers)],
                                                headers: headers)
        let statusBlock = completeResponse.dictionary("Status")
        let completionCode = completeResponse.int("ec", default: statusBlock.int("ec", default: 0))
        if completionCode != 0 && completionCode != -20230 && completionCode != 1 {
            try assertNoError(completeResponse, stage: "complete")
        }

        guard let serverM2 = completeResponse["M2"] as? Data else {
            throw AppleAuthError.protocolError("GrandSlam complete 响应缺少服务端证明 M2。")
        }
        let verifiedM2 = serverM2.withUnsafeBytes { bytes in
            ls_srp_verify_m2(srp, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
        }
        guard verifiedM2 == 1 else {
            AppLog.error("auth", "M2 校验失败，已拒绝建立会话")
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
        let adsid = (spd["adsid"] as? String) ?? ""
        let gsToken = (spd["GsIdmsToken"] as? String) ?? ""
        let accountName = (spd["acname"] as? String) ?? appleID
        guard !adsid.isEmpty, !gsToken.isEmpty else {
            throw AppleAuthError.protocolError("解密后的 spd 缺少 adsid / GsIdmsToken。")
        }
        guard let sk = spd["sk"] as? Data, !sk.isEmpty,
              let spdChallenge = spd["c"] as? Data, !spdChallenge.isEmpty else {
            throw AppleAuthError.protocolError("解密后的 spd 缺少 sk / c，无法申请开发者服务令牌。")
        }

        // AltSign 语义：Status.au == trustedDeviceSecondaryAuth 表示需要双重认证
        if (statusBlock["au"] as? String) == "trustedDeviceSecondaryAuth" {
            pending = Pending(appleID: appleID,
                              password: password,
                              adsid: adsid,
                              gsIdmsToken: gsToken,
                              sk: sk,
                              challenge: spdChallenge,
                              accountName: accountName)
            let phones = parsePhoneNumbers(statusBlock["trustedPhoneNumbers"])
            var trustedCount = statusBlock.int("trustedDeviceCount", default: 0)
            if trustedCount == 0 && phones.isEmpty { trustedCount = 1 }
            AppLog.info("auth", "需要双重认证（受信任设备 \(trustedCount)，手机号 \(phones.count)）")
            return .needsTwoFactor(TwoFactorChallenge(adsid: adsid,
                                                      gsIdmsToken: gsToken,
                                                      trustedDeviceCount: trustedCount,
                                                      trustedPhoneNumbers: phones))
        }

        // 用 spd 里的 sk / c 向 GrandSlam 申请 Xcode 开发者服务令牌（com.apple.gs.xcode.auth）
        let freshHeaders = try await currentAnisette()
        let appToken = try await fetchXcodeAppToken(sk: sk,
                                                    adsid: adsid,
                                                    gsIdmsToken: gsToken,
                                                    challenge: spdChallenge,
                                                    headers: freshHeaders)
        AppLog.info("auth", "登录成功，已取得开发者服务令牌")
        return .authenticated(AppleIDSessionToken(appleID: appleID,
                                                  dsid: adsid,
                                                  authToken: appToken,
                                                  adsid: adsid,
                                                  gsIdmsToken: gsToken,
                                                  accountName: accountName,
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
                                    headers: AnisetteHeaders) async throws -> String {
        let app = Self.xcodeAppIdentifier
        let checksum = Self.hmacSHA256(key: sk,
                                       data: Data("apptokens".utf8) + Data(adsid.utf8) + Data(app.utf8))
        let request: [String: Any] = [
            "u": adsid,
            "app": [app],
            "c": challenge,
            "t": gsIdmsToken,
            "checksum": checksum,
            "cpd": cpd(anisette: headers),
            "o": "apptokens"
        ]
        let response = try await gsPost(body: request, headers: headers)
        let status = response.dictionary("Status")
        let ec = response.int("ec", default: status.int("ec", default: 0))
        guard ec == 0 else {
            let em = (response["em"] as? String) ?? (status["em"] as? String) ?? ""
            AppLog.error("auth", "apptokens 失败 ec=\(ec) em=\(em)")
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

    // MARK: - 双重认证

    /// 请求向受信任设备推送验证码。
    func requestTrustedDevicePush() async throws {
        let state = try requirePending()
        let headers = try await currentAnisette()
        let response = try await authPost(path: "/auth/verify/trusteddevice",
                                          body: ["o": "init", "cpd": baseCPD(state: state)],
                                          headers: headers)
        try assertNoError(response, stage: "trusteddevice-init")
    }

    /// 提交受信任设备上显示的六位验证码。
    func submitTrustedDeviceCode(_ code: String) async throws -> TwoFactorCompletion {
        let state = try requirePending()
        let headers = try await currentAnisette()
        var cpd = baseCPD(state: state)
        cpd["securityCode"] = ["code": code]
        let response = try await authPost(path: "/auth/verify/trusteddevice/securitycode",
                                          body: ["o": "complete", "cpd": cpd],
                                          headers: headers)
        return try await finishTwoFactor(response, state: state)
    }

    /// 请求向指定受信任手机号发送短信验证码。
    func requestSMS(to phoneID: Int) async throws {
        let state = try requirePending()
        let headers = try await currentAnisette()
        var cpd = baseCPD(state: state)
        cpd["phoneNumber"] = ["id": phoneID]
        let response = try await authPost(path: "/auth/verify/phone",
                                          body: ["o": "init", "cpd": cpd],
                                          headers: headers)
        try assertNoError(response, stage: "phone-init")
    }

    /// 提交短信验证码。
    func submitSMSCode(_ code: String, phoneID: Int) async throws -> TwoFactorCompletion {
        let state = try requirePending()
        let headers = try await currentAnisette()
        var cpd = baseCPD(state: state)
        cpd["phoneNumber"] = ["id": phoneID]
        cpd["securityCode"] = ["code": code]
        let response = try await authPost(path: "/auth/verify/phone/securitycode",
                                          body: ["o": "complete", "cpd": cpd],
                                          headers: headers)
        return try await finishTwoFactor(response, state: state)
    }

    func reset() {
        pending = nil
    }

    /// 2FA 校验通过后，用 Pending 里保留的 sk/c 补申请 Xcode 令牌（与直登路径一致），
    /// 并把密码交回上层持久化——否则后台静默重登与开发者服务都会失败。
    private func finishTwoFactor(_ response: [String: Any], state: Pending) async throws -> TwoFactorCompletion {
        let status = response.dictionary("Status")
        let ec = response.int("ec", default: status.int("ec", default: 0))
        let em = (response["em"] as? String) ?? (status["em"] as? String) ?? ""
        if ec != 0 {
            AppLog.error("auth", "双重认证失败 ec=\(ec) em=\(em)")
            throw AppleAuthError.server(code: ec, message: em.isEmpty ? "验证码校验失败" : em)
        }
        let headers = try await currentAnisette()
        let appToken = try await fetchXcodeAppToken(sk: state.sk,
                                                    adsid: state.adsid,
                                                    gsIdmsToken: state.gsIdmsToken,
                                                    challenge: state.challenge,
                                                    headers: headers)
        pending = nil
        AppLog.info("auth", "双重认证完成，已取得开发者服务令牌")
        let token = AppleIDSessionToken(appleID: state.appleID,
                                        dsid: state.adsid,
                                        authToken: appToken,
                                        adsid: state.adsid,
                                        gsIdmsToken: state.gsIdmsToken,
                                        accountName: state.accountName,
                                        createdAt: Date())
        return TwoFactorCompletion(token: token, password: state.password)
    }

    // MARK: - SRP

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

    // MARK: - CPD

    /// GrandSlam CPD（对齐 isideload get_client_provided_data：字符串布尔 + anisette 头集合）。
    private func cpd(anisette: AnisetteHeaders) -> [String: Any] {
        var cpd: [String: Any] = [
            "bootstrap": "true",
            "icscrec": "true",
            "loc": "en_US",
            "pbe": "false",
            "prkgen": "true",
            "svct": "iCloud"
        ]
        for (key, value) in anisette.cpdFields {
            cpd[key] = value
        }
        return cpd
    }

    private func baseCPD(state: Pending) -> [String: Any] {
        var cpd: [String: Any] = [
            "AppleID": state.appleID,
            "adsid": state.adsid,
            "ClientInfo": ["AppleIDClientIdentifier": clientID, "ClientVersion": "1.0"]
        ]
        if !state.gsIdmsToken.isEmpty { cpd["GsIdmsToken"] = state.gsIdmsToken }
        return cpd
    }

    // MARK: - Networking

    private func clientInfo(from headers: AnisetteHeaders) -> AnisetteClientInfo {
        AnisetteClientInfo(
            clientInfo: headers.clientInfo ?? "<iPhone17,2> <iOS;27.0;23A000> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
            userAgent: headers.userAgent ?? "akd/1.0 CFNetwork/808.1.4")
    }

    /// GsService2 请求：anisette 只进 CPD，HTTP 头只带与 ADI 类型一致的基础头。
    private func gsPost(body: [String: Any], headers: AnisetteHeaders) async throws -> [String: Any] {
        let info = clientInfo(from: headers)
        let url = await GrandSlamTransport.gsServiceURL(clientInfo: info)
        return try await GrandSlamTransport.plistPost(url: url, body: body, wrap: true, clientInfo: info)
    }

    /// /auth/verify 旧接口：不封装 Header/Request，anisette 以 HTTP 头发送。
    private func authPost(path: String, body: [String: Any], headers: AnisetteHeaders) async throws -> [String: Any] {
        let info = clientInfo(from: headers)
        var extra: [String: String] = [
            "X-Apple-I-MD": headers.oneTimePassword,
            "X-Apple-I-MD-M": headers.machineID,
            "X-Apple-I-MD-RINFO": headers.routingInfo,
            "X-Mme-Device-Id": headers.deviceUniqueIdentifier
        ]
        if !headers.localUserID.isEmpty { extra["X-Apple-I-MD-LU"] = headers.localUserID }
        return try await GrandSlamTransport.plistPost(url: baseURL.absoluteString + path,
                                                      body: body,
                                                      wrap: false,
                                                      clientInfo: info,
                                                      extraHeaders: extra)
    }

    private func currentAnisette() async throws -> AnisetteHeaders {
        guard let headers = await anisette.current() else {
            let reason = (await anisette.lastError) ?? "anisette 不可用"
            throw AppleAuthError.anisetteUnavailable(reason)
        }
        return headers
    }

    private func requirePending() throws -> Pending {
        guard let pending else { throw AppleAuthError.twoFactorNotStarted }
        return pending
    }

    /// GrandSlam 要求 anisette resync 时返回 sim（Status.hsc == 434，sim 在 Status.X-Apple-I-MD-DATA）。
    private static func resyncSIM(from response: [String: Any]) -> String? {
        let status = response.dictionary("Status")
        guard status.intValue("hsc") == 434 else { return nil }
        if let data = status["X-Apple-I-MD-DATA"] as? Data {
            return data.base64EncodedString()
        }
        if let string = status["X-Apple-I-MD-DATA"] as? String, !string.isEmpty {
            return string
        }
        return nil
    }

    private func assertNoError(_ response: [String: Any], stage: String) throws {
        let status = response.dictionary("Status")
        let ec = response.int("ec", default: status.int("ec", default: 0))
        guard ec == 0 else {
            let em = (response["em"] as? String) ?? (status["em"] as? String) ?? ""
            AppLog.error("auth", "\(stage) 失败 ec=\(ec) em=\(em)")
            if [-22406, -20101, -22410, -22411].contains(ec) { throw AppleAuthError.invalidCredentials }
            throw AppleAuthError.server(code: ec, message: em)
        }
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
