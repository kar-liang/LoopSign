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

/// complete 响应后的双重认证路由（纯逻辑，供单测覆盖）。
enum TwoFactorRoute: Equatable {
    case none        // 无需 2FA（含 au == repair：账号未设置双重认证）
    case device      // 受信任设备推送
    case sms         // 短信验证码
    case alreadySent // hsc 409：验证码已发送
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
        AppLog.info("auth", "开始登录（anisette 来源 \(headers.source)，客户端类型 \(headers.clientInfoKind)，身份头 X-Apple-Client-App-Name/X-Apple-I-Client-Bundle-Id + cpd capp/cbid，序列号头 X-Apple-I-SRL-NO）")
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
                                       "cpd": import Foundation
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

/// complete 响应后的双重认证路由（纯逻辑，供单测覆盖）。
enum TwoFactorRoute: Equatable {
    case none        // 无需 2FA（含 au == repair：账号未设置双重认证）
    case device      // 受信任设备推送
    case sms         // 短信验证码
    case alreadySent // hsc 409：验证码已发送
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
        AppLog.info("auth", "开始登录（anisette 来源 \(headers.source)，客户端类型 \(headers.clientInfoKind)，身份头 X-Apple-Client-App-Name/X-Apple-I-Client-Bundle-Id + cpd capp/cbid，序列号头 X-Apple-I-SRL-NO）")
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
                                       "cpd": Self.cpd(anisette: headers, includeAppIdentity: true)]
        var initResponse = try await gsPost(body: initBody, headers: headers)
        if let sim = Self.resyncSIM(from: initResponse) {
            AppLog.info("auth", "GrandSlam 要求 anisette resync（hsc 434）")
            guard let fresh = await anisette.resync(sim: sim) else {
                throw AppleAuthError.anisetteUnavailable("anisette resync 失败")
            }
            headers = fresh
            var retryBody = initBody
            retryBody["cpd"] = Self.cpd(anisette: headers, includeAppIdentity: true)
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
                                                       "cpd": Self.cpd(anisette: headers, includeAppIdentity: true)],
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

        // Status.au 路由（对齐 isideload）：trustedDeviceSecondaryAuth=设备推送，
        // secondaryAuth=短信，repair=未设置 2FA 直接放行，未知 au 按需要 2FA 处理；
        // hsc 409 表示验证码已发送。跳过 2FA 直接申请令牌会被 Apple 以 -22411 拒绝。
        let au = statusBlock["au"] as? String
        let hsc = statusBlock.intValue("hsc") ?? 0
        AppLog.info("auth", "complete 状态 au=\(au ?? "无") hsc=\(hsc)")
        let route = Self.twoFactorRoute(au: au, hsc: hsc)
        if route != .none {
            pending = Pending(appleID: appleID,
                              password: password,
                              adsid: adsid,
                              gsIdmsToken: gsToken,
                              sk: sk,
                              challenge: spdChallenge,
                              accountName: accountName)
            var phones = parsePhoneNumbers(statusBlock["trustedPhoneNumbers"])
            var trustedCount = statusBlock.int("trustedDeviceCount", default: 0)
            if route == .sms {
                trustedCount = 0
                if phones.isEmpty { phones = [TrustedPhoneNumber(id: 1, number: "受信任手机号", pushMode: nil)] }
            } else if trustedCount == 0 && phones.isEmpty {
                trustedCount = 1
            }
            AppLog.info("auth", "需要双重认证（au=\(au ?? "无")，受信任设备 \(trustedCount)，手机号 \(phones.count)）")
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
            "cpd": Self.cpd(anisette: headers),
            "o": "apptokens"
        ]
        // 分阶段宣称 + 同会话变体探针：apptokens 改宣称 Mac（非 Mac 身份 ec=-80046
        // 不发 Xcode 令牌），改宣称后报 ec=-22410 时在同一次登录内依次试不同 Mac
        // 宣称形态判别一致性检查；anisette 头（CPD）与 identifier 不变，
        // 原始身份已是 Mac 时只试原始宣称一次。成功即停，全部失败抛最后一个错误。
        let originalInfo = clientInfo(from: headers)
        let variants = originalInfo.appTokenVariants
        AppLog.info("auth", "apptokens 阶段宣称 \(headers.clientInfoKind)->macos，变体 \(variants.count) 个")
        let response = try await AppTokenProbe.run(variants: variants) { variant in
            let resp = try await gsPost(body: request, headers: headers,
                                        clientInfoOverride: variant.info,
                                        normalizeClientInfo: !variant.preserveSpelling)
            let status = resp.dictionary("Status")
            let ec = resp.int("ec", default: status.int("ec", default: 0))
            let hsc = status.int("hsc", default: 0)
            AppLog.info("auth", "apptokens 变体 \(variant.name) ec=\(ec) hsc=\(hsc)")
            guard ec == 0 else {
                let em = (resp["em"] as? String) ?? (status["em"] as? String) ?? ""
                throw AppleAuthError.server(code: ec, message: em.isEmpty ? "申请开发者服务令牌失败" : em)
            }
            return resp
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

    /// 请求向受信任设备推送验证码（对齐 isideload：GET bag 的 trustedDeviceSecondaryAuth）。
    func requestTrustedDevicePush() async throws {
        let state = try requirePending()
        let headers = try await currentAnisette()
        let info = clientInfo(from: headers)
        let url = await GrandSlamTransport.bagURL("trustedDeviceSecondaryAuth", clientInfo: info,
                                                  fallback: "https://gsa.apple.com/auth/verify/trusteddevice")
        let (status, _) = try await authRequest(method: "GET", url: url, state: state, headers: headers)
        guard (200..<300).contains(status) else {
            throw AppleAuthError.server(code: status, message: "请求受信任设备验证码失败（HTTP \(status)）")
        }
        AppLog.info("auth", "已请求受信任设备推送验证码")
    }

    /// 提交受信任设备上显示的六位验证码（对齐 isideload：GET validateCode + security-code 头）。
    func submitTrustedDeviceCode(_ code: String) async throws -> TwoFactorCompletion {
        let state = try requirePending()
        let headers = try await currentAnisette()
        let info = clientInfo(from: headers)
        let url = await GrandSlamTransport.bagURL("validateCode", clientInfo: info,
                                                  fallback: "https://gsa.apple.com/auth/verify/trusteddevice/securitycode")
        let (status, data) = try await authRequest(method: "GET", url: url, state: state, headers: headers,
                                                   extraHeaders: ["security-code": code])
        guard (200..<300).contains(status) else {
            throw AppleAuthError.server(code: status, message: "提交验证码失败（HTTP \(status)）")
        }
        if let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] {
            let statusBlock = plist.dictionary("Status")
            let ec = plist.int("ec", default: statusBlock.int("ec", default: 0))
            if ec != 0 {
                let em = (plist["em"] as? String) ?? (statusBlock["em"] as? String) ?? ""
                AppLog.error("auth", "受信任设备验证码校验失败 ec=\(ec) em=\(em)")
                throw AppleAuthError.server(code: ec, message: em.isEmpty ? "验证码校验失败" : em)
            }
        }
        AppLog.info("auth", "受信任设备验证码校验通过，重新登录")
        return try await reloginAfterTwoFactor(state: state)
    }

    /// 请求向指定受信任手机号发送短信验证码（对齐 isideload：PUT JSON）。
    func requestSMS(to phoneID: Int) async throws {
        let state = try requirePending()
        let headers = try await currentAnisette()
        let body: [String: Any] = ["phoneNumber": ["id": phoneID], "mode": "sms"]
        let (status, data) = try await authRequest(method: "PUT", url: "https://gsa.apple.com/auth/verify/phone",
                                                   state: state, headers: headers, jsonBody: body)
        if (200..<300).contains(status) {
            AppLog.info("auth", "已请求短信验证码（手机号 id=\(phoneID)）")
            return
        }
        let (code, message) = Self.smsServiceError(data)
        // -22979/-22981：Apple 拒绝重发，但上一条验证码仍有效，按已发送处理。
        if code == "-22979" || code == "-22981" {
            AppLog.warn("auth", "短信重发被拒（\(code)），沿用上一条验证码")
            return
        }
        AppLog.error("auth", "请求短信验证码失败 HTTP \(status) code=\(code) \(message)")
        throw AppleAuthError.server(code: Int(code) ?? status, message: message.isEmpty ? "请求短信验证码失败" : message)
    }

    /// 提交短信验证码（对齐 isideload：POST JSON）。
    func submitSMSCode(_ code: String, phoneID: Int) async throws -> TwoFactorCompletion {
        let state = try requirePending()
        let headers = try await currentAnisette()
        let body: [String: Any] = ["securityCode": ["code": code], "phoneNumber": ["id": phoneID], "mode": "sms"]
        let (status, data) = try await authRequest(method: "POST", url: "https://gsa.apple.com/auth/verify/phone/securitycode",
                                                   state: state, headers: headers, jsonBody: body)
        guard (200..<300).contains(status) else {
            let (errorCode, message) = Self.smsServiceError(data)
            AppLog.error("auth", "短信验证码校验失败 HTTP \(status) code=\(errorCode) \(message)")
            throw AppleAuthError.server(code: Int(errorCode) ?? status, message: message.isEmpty ? "验证码校验失败" : message)
        }
        AppLog.info("auth", "短信验证码校验通过，重新登录")
        return try await reloginAfterTwoFactor(state: state)
    }

    /// 2FA 校验通过后完整重新登录（对齐 isideload 的 NeedsLogin）：新一轮 SRP complete
    /// 不再要求 2FA，随后在 authenticate 内申请开发者服务令牌。
    private func reloginAfterTwoFactor(state: Pending) async throws -> TwoFactorCompletion {
        pending = nil
        let outcome = try await authenticate(appleID: state.appleID, password: state.password)
        switch outcome {
        case .authenticated(let token):
            AppLog.info("auth", "双重认证后重新登录成功")
            return TwoFactorCompletion(token: token, password: state.password)
        case .needsTwoFactor:
            throw AppleAuthError.protocolError("双重认证后仍被要求验证，请稍后再试。")
        }
    }

    /// /auth/verify 接口的通用请求：anisette 以 HTTP 头发送，另带 X-Apple-Identity-Token。
    private func authRequest(method: String, url: String, state: Pending, headers: AnisetteHeaders,
                             extraHeaders: [String: String] = [:], jsonBody: [String: Any]? = nil) async throws -> (Int, Data) {
        guard let endpoint = URL(string: url) else { throw AppleAuthError.network("无效地址 \(url)") }
        var request = URLRequest(url: endpoint)
        request.httpMethod = method
        request.timeoutInterval = 30
        let info = clientInfo(from: headers)
        GrandSlamTransport.applyBaseHeaders(to: &request, clientInfo: info)
        request.setValue(headers.oneTimePassword, forHTTPHeaderField: "X-Apple-I-MD")
        request.setValue(headers.machineID, forHTTPHeaderField: "X-Apple-I-MD-M")
        request.setValue(headers.routingInfo, forHTTPHeaderField: "X-Apple-I-MD-RINFO")
        request.setValue(headers.deviceUniqueIdentifier, forHTTPHeaderField: "X-Mme-Device-Id")
        if !headers.localUserID.isEmpty { request.setValue(headers.localUserID, forHTTPHeaderField: "X-Apple-I-MD-LU") }
        let identity = Data("\(state.adsid):\(state.gsIdmsToken)".utf8).base64EncodedString()
        request.setValue(identity, forHTTPHeaderField: "X-Apple-Identity-Token")
        for (key, value) in extraHeaders { request.setValue(value, forHTTPHeaderField: key) }
        if let jsonBody {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONSerialization.data(withJSONObject: jsonBody)
        }
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw AppleAuthError.network("无 HTTP 响应") }
        return (http.statusCode, data)
    }

    /// 短信接口的服务错误解析：JSON 形如 {"serviceErrors":[{"code":"-21669","title":...,"message":...}]}。
    private static func smsServiceError(_ data: Data) -> (String, String) {
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let errors = json["serviceErrors"] as? [[String: Any]],
              let first = errors.first else { return ("", "") }
        let code = (first["code"] as? String) ?? ""
        let message = (first["message"] as? String) ?? (first["title"] as? String) ?? ""
        return (code, message)
    }


    func reset() {
        pending = nil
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
    static func cpd(anisette: AnisetteHeaders, includeAppIdentity: Bool = false) -> [String: Any] {
        var cpd: [String: Any] = [
            "bootstrap": "true",
            // 来源 App 身份（-20970 修复）：与 HTTP 头 X-Apple-Client-App-Name /
            // X-Apple-I-Client-Bundle-Id 成对，仅 init/complete 的 cpd 带。
            "icscrec": "true",
            "loc": "en_US",
            "pbe": "false",
            "prkgen": "true",
            "svct": "iCloud"
        ]
        for (key, value) in anisette.cpdFields {
            cpd[key] = value
        }
        if includeAppIdentity {
            cpd["capp"] = GrandSlamTransport.clientAppName
            cpd["cbid"] = GrandSlamTransport.clientBundleID
        }
        return cpd
    }

    // MARK: - Networking

    private func clientInfo(from headers: AnisetteHeaders) -> AnisetteClientInfo {
        AnisetteClientInfo(
            clientInfo: headers.clientInfo ?? "<iPhone17,2> <iOS;27.0;23A000> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
            userAgent: headers.userAgent ?? "akd/1.0 CFNetwork/808.1.4")
    }

    /// GsService2 请求：anisette 只进 CPD，HTTP 头只带与 ADI 类型一致的基础头。
    /// clientInfoOverride 仅 apptokens 阶段传入（分阶段宣称 Mac）；init/complete 不传，保持原始身份。
    private func gsPost(body: [String: Any],
                        headers: AnisetteHeaders,
                        clientInfoOverride: AnisetteClientInfo? = nil,
                        normalizeClientInfo: Bool = true) async throws -> [String: Any] {
        let info = clientInfoOverride ?? clientInfo(from: headers)
        let url = await GrandSlamTransport.gsServiceURL(clientInfo: info)
        let operation = body["o"] as? String
        return try await GrandSlamTransport.plistPost(url: url, body: body, wrap: true,
                                                      clientInfo: info,
                                                      normalizeClientInfo: normalizeClientInfo,
                                                      includeAppIdentity: operation == "init" || operation == "complete",
                                                      extraHeaders: ["X-Apple-I-SRL-NO": headers.effectiveSerialNumber])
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

    static func twoFactorRoute(au: String?, hsc: Int) -> TwoFactorRoute {
        if let au, !au.isEmpty {
            switch au {
            case "trustedDeviceSecondaryAuth": return .device
            case "secondaryAuth": return .sms
            case "repair": return .none
            default:
                AppLog.warn("auth", "未知 au=\(au)，按需要双重认证处理")
                return .device
            }
        }
        if hsc == 409 { return .alreadySent }
        return .none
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
