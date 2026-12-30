import Foundation
import CryptoKit
import Security

/// anisette v3 本机配给状态：16 字节随机 identifier + Apple 配给的 adi_pb。
/// identifier 在本机生成并存钥匙串，每个安装独立——不再与所有客户端共享同一 anisette 身份。
struct AnisetteV3State: Codable, Equatable {
    var identifier: Data
    var adiPB: Data?
    /// adi_pb 是在哪台服务器上配给的：adi_pb 不能跨服务器用（各家 ADI 实现状态格式不同），
    /// 换服务器先重新配给（2026-12-20 自建服务器切换需求）。
    var provisionedServer: String?

    var isProvisioned: Bool { adiPB != nil }

    /// identifier 的不可逆指纹（SHA256 前 8 位 hex），只用于日志判别，
    /// 绝不打印 identifier / adi_pb 原文。
    var identifierFingerprint: String {
        String(mdLUHex.prefix(8))
    }

    /// X-Apple-I-MD-LU：SHA256(identifier) 的小写 hex（与 isideload 一致）。
    var mdLUHex: String {
        SHA256.hash(data: identifier).map { String(format: "%02x", $0) }.joined()
    }

    /// X-Mme-Device-Id：identifier 按 UUID 字节序格式化（小写）。
    var deviceID: String {
        let bytes = [UInt8](identifier.prefix(16))
        guard bytes.count == 16 else { return UUID().uuidString.lowercased() }
        let hex = bytes.map { String(format: "%02x", $0) }
        return "\(hex[0...3].joined())-\(hex[4...5].joined())-\(hex[6...7].joined())-\(hex[8...9].joined())-\(hex[10...15].joined())"
    }

    static func fresh() -> AnisetteV3State {
        var bytes = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        return AnisetteV3State(identifier: Data(bytes), adiPB: nil)
    }
}

enum AnisetteV3Error: LocalizedError {
    case server(String)
    case provisioning(String)
    case unusableClientInfo(String)

    var errorDescription: String? {
        switch self {
        case .server(let message): return "anisette v3 服务：\(message)"
        case .provisioning(let message): return "anisette 配给失败：\(message)"
        case .unusableClientInfo(let kind): return "anisette 服务器客户端类型为 \(kind)，Apple 已拒绝该类型"
        }
    }
}

/// anisette v3 远程配给提供者（对齐 isideload RemoteV3AnisetteProvider 的协议模型）。
///
/// 隐私边界：发往 anisette 服务器的只有 identifier / adi_pb 配给材料（resync 时加 sim），
/// 邮箱与密码永不离开本机；服务器只能生成 OTP 头，无法代替登录。
actor AnisetteV3Provider {
    private let servers: [String]
    private var state: AnisetteV3State
    private var clientInfoCache: [String: AnisetteClientInfo] = [:]

    private static let keychainService = "com.loopsign.anisette"
    private static let keychainAccount = "v3-state"

    init(servers: [String]) {
        self.servers = servers
        if let data = KeychainStore.get(service: Self.keychainService, account: Self.keychainAccount),
           let decoded = try? JSONDecoder().decode(AnisetteV3State.self, from: data),
           decoded.identifier.count == 16 {
            self.state = decoded
        } else {
            let fresh = AnisetteV3State.fresh()
            self.state = fresh
            Self.persist(fresh)
        }
    }

    var isProvisioned: Bool { state.isProvisioned }

    /// 清除钥匙串里的 v3 配给状态（identifier + adi_pb），返回被清 identifier 的指纹
    /// （无状态或解码失败返回 nil）。下次取头生成新 identifier 并重新配给。
    /// 只删 v3-state 一项，不动其他钥匙串内容。
    static func clearPersistedState() -> String? {
        var fingerprint: String?
        if let data = KeychainStore.get(service: keychainService, account: keychainAccount),
           let decoded = try? JSONDecoder().decode(AnisetteV3State.self, from: data),
           decoded.identifier.count == 16 {
            fingerprint = decoded.identifierFingerprint
        }
        KeychainStore.delete(service: keychainService, account: keychainAccount)
        return fingerprint
    }

    /// 取一份新的 anisette 头。单次最多尝试 3 个服务器；取头失败不消耗登录尝试（还没走到 SRP）。
    func headers(sim: String? = nil) async throws -> AnisetteHeaders {
        AppLog.info("anisette", "取头：服务器 \(servers.map { Self.host(of: $0) }.joined(separator: ", "))，identifier 指纹 \(state.identifierFingerprint)，provisionedServer \(state.provisionedServer.map { Self.host(of: $0) } ?? "无")，adi_pb \(state.adiPB?.count ?? 0) 字节")
        var lastError: Error?
        for server in servers.prefix(3) {
            do {
                return try await headers(from: server, sim: sim)
            } catch {
                lastError = error
                AppLog.warn("anisette", "服务器 \(Self.host(of: server)) 失败：\(error.localizedDescription)")
            }
        }
        throw lastError ?? AnisetteV3Error.server("没有可用的 anisette 服务器")
    }

    private func headers(from server: String, sim: String?) async throws -> AnisetteHeaders {
        let info = try await clientInfo(server: server)
        guard info.isUsableForRemoteLogin else {
            throw AnisetteV3Error.unusableClientInfo(info.kind)
        }
        if !state.isProvisioned || state.provisionedServer != server {
            try await provision(server: server, clientInfo: info)
        }
        do {
            return try await fetchHeaders(server: server, clientInfo: info, sim: sim)
        } catch {
            // 服务器换了 ADI 身份档案后旧 adi_pb 被拒（-45061 reprovision required）：
            // 清掉旧配给重新配给一次再重试（2026-12-20 jkcoxson 换 Mac 档案实测）。
            guard Self.needsReprovision(error) else { throw error }
            AppLog.warn("anisette", "服务器要求重新配给，清除旧 adi_pb 后重试")
            state.adiPB = nil
            state.provisionedServer = nil
            Self.persist(state)
            try await provision(server: server, clientInfo: info)
            return try await fetchHeaders(server: server, clientInfo: info, sim: sim)
        }
    }

    // MARK: - client_info

    func clientInfo(server: String) async throws -> AnisetteClientInfo {
        if let cached = clientInfoCache[server] { return cached }
        guard let url = URL(string: "\(server)/v3/client_info") else {
            throw AnisetteV3Error.server("服务地址无效：\(server)")
        }
        var request = URLRequest(url: url)
        request.timeoutInterval = 15
        let (data, response) = try await send(request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw AnisetteV3Error.server("client_info HTTP \((response as? HTTPURLResponse)?.statusCode ?? 0)")
        }
        guard let info = try? JSONDecoder().decode(AnisetteClientInfo.self, from: data) else {
            throw AnisetteV3Error.server("client_info 响应格式异常")
        }
        clientInfoCache[server] = info
        AppLog.info("anisette", "服务器 \(Self.host(of: server)) 客户端类型 \(info.kind)")
        return info
    }

    // MARK: - get_headers

    private func fetchHeaders(server: String, clientInfo: AnisetteClientInfo, sim: String?) async throws -> AnisetteHeaders {
        guard let adiPB = state.adiPB else {
            throw AnisetteV3Error.provisioning("尚未配给")
        }
        guard let url = URL(string: "\(server)/v3/get_headers") else {
            throw AnisetteV3Error.server("服务地址无效：\(server)")
        }
        var body: [String: String] = [
            "identifier": state.identifier.base64EncodedString(),
            "adi_pb": adiPB.base64EncodedString()
        ]
        if let sim {
            body["sim"] = sim
            body["device_id"] = state.deviceID
            body["md_lu"] = state.mdLUHex
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.timeoutInterval = 20
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: body)

        let (data, response) = try await send(request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw AnisetteV3Error.server("get_headers HTTP \((response as? HTTPURLResponse)?.statusCode ?? 0)")
        }
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw AnisetteV3Error.server("get_headers 响应不是 JSON")
        }
        let result = json["result"] as? String ?? ""
        guard result == "Headers" else {
            let message = json["message"] as? String ?? "未知错误"
            throw AnisetteV3Error.server(message)
        }
        guard let otp = json["X-Apple-I-MD"] as? String, !otp.isEmpty,
              let machineID = json["X-Apple-I-MD-M"] as? String, !machineID.isEmpty else {
            throw AnisetteV3Error.server("get_headers 响应缺少 X-Apple-I-MD / X-Apple-I-MD-M")
        }
        return AnisetteHeaders(machineID: machineID,
                               oneTimePassword: otp,
                               routingInfo: (json["X-Apple-I-MD-RINFO"] as? String) ?? "0",
                               localUserID: state.mdLUHex,
                               deviceUniqueIdentifier: state.deviceID,
                               serialNumber: AnisetteSerial.value,
                               clientInfo: clientInfo.clientInfo,
                               userAgent: clientInfo.userAgent,
                               capturedAt: Date(),
                               source: "remote-v3")
    }

    // MARK: - Provisioning (websocket + GrandSlam mid* 接口)

    private func provision(server: String, clientInfo: AnisetteClientInfo) async throws {
        let bag = await GrandSlamTransport.urlBag(clientInfo: clientInfo)
        guard let startURL = bag["midStartProvisioning"],
              let finishURL = bag["midFinishProvisioning"] else {
            throw AnisetteV3Error.provisioning("URL bag 缺少配给接口地址")
        }
        let wsURLString = "\(server)/v3/provisioning_session"
            .replacingOccurrences(of: "https://", with: "wss://")
            .replacingOccurrences(of: "http://", with: "ws://")
        guard let wsURL = URL(string: wsURLString) else {
            throw AnisetteV3Error.provisioning("配给通道地址无效")
        }
        AppLog.info("anisette", "开始配给（服务器 \(Self.host(of: server))）")

        let task = URLSession.shared.webSocketTask(with: wsURL)
        task.resume()
        defer { task.cancel(with: .normalClosure, reason: nil) }

        let provisioningHeaders = [
            "X-Apple-I-MD-LU": state.mdLUHex,
            "X-Mme-Device-Id": state.deviceID,
            "X-Apple-I-SRL-NO": AnisetteSerial.value
        ]

        // 60 秒总超时：配给是三段往返，正常几秒内完成。
        try await withThrowingTaskGroup(of: Void.self) { group in
            group.addTask {
                try await Task.sleep(nanoseconds: 60_000_000_000)
                throw AnisetteV3Error.provisioning("配给超时，请换一个 anisette 服务器重试")
            }
            group.addTask { [self] in
                while true {
                    let message = try await task.receive()
                    guard case .string(let text) = message,
                          let json = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any],
                          let result = json["result"] as? String else {
                        throw AnisetteV3Error.provisioning("配给通道消息格式异常")
                    }
                    switch result {
                    case "GiveIdentifier":
                        try await Self.sendJSON(task, ["identifier": await self.state.identifier.base64EncodedString()])
                    case "GiveStartProvisioningData":
                        let response = try await GrandSlamTransport.plistPost(
                            url: startURL,
                            body: [:],
                            wrap: true, emptyHeader: true,
                            clientInfo: clientInfo,
                            extraHeaders: provisioningHeaders)
                        guard let spim = response["spim"] as? String, !spim.isEmpty else {
                            throw AnisetteV3Error.provisioning("midStartProvisioning 响应缺少 spim")
                        }
                        try await Self.sendJSON(task, ["spim": spim])
                    case "GiveEndProvisioningData":
                        guard let cpim = json["cpim"] as? String, !cpim.isEmpty else {
                            throw AnisetteV3Error.provisioning("配给通道缺少 cpim")
                        }
                        let response = try await GrandSlamTransport.plistPost(
                            url: finishURL,
                            body: ["cpim": cpim],
                            wrap: true, emptyHeader: true,
                            clientInfo: clientInfo,
                            extraHeaders: provisioningHeaders)
                        guard let ptm = response["ptm"] as? String,
                              let tk = response["tk"] as? String else {
                            // 把苹果的实际返回带进日志：自建服务器配给失败时能定位是 cpim 被拒还是格式问题
                            let keys = response.keys.sorted().joined(separator: ",")
                            let err = (response["error"] as? String) ?? (response["errorMessage"] as? String) ?? ""
                            AppLog.warn("anisette", "midFinishProvisioning 无 ptm/tk，响应键：\(keys) \(err)")
                            throw AnisetteV3Error.provisioning("midFinishProvisioning 响应缺少 ptm/tk（键：\(keys)）")
                        }
                        try await Self.sendJSON(task, ["ptm": ptm, "tk": tk])
                    case "ProvisioningSuccess":
                        guard let encoded = json["adi_pb"] as? String,
                              let adiPB = Data(base64Encoded: encoded) else {
                            throw AnisetteV3Error.provisioning("配给成功消息缺少 adi_pb")
                        }
                        await self.storeProvisioned(adiPB: adiPB, server: server)
                        AppLog.info("anisette", "配给成功，adi_pb \(adiPB.count) 字节")
                        return
                    case "Timeout":
                        throw AnisetteV3Error.provisioning("服务器配给超时")
                    case "InvalidIdentifier":
                        throw AnisetteV3Error.provisioning("identifier 无效")
                    case "StartProvisioningError", "EndProvisioningError":
                        throw AnisetteV3Error.provisioning(json["message"] as? String ?? "服务器配给错误")
                    default:
                        throw AnisetteV3Error.provisioning("未知配给消息：\(result)")
                    }
                }
            }
            try await group.next()
            group.cancelAll()
        }
    }

    static func needsReprovision(_ error: Error) -> Bool {
        let text = error.localizedDescription.lowercased()
        return text.contains("-45061") || text.contains("reprovision") || text.contains("not provisioned")
    }

    private func storeProvisioned(adiPB: Data, server: String) {
        state.adiPB = adiPB
        state.provisionedServer = server
        Self.persist(state)
    }

    private static func sendJSON(_ task: URLSessionWebSocketTask, _ object: [String: String]) async throws {
        let data = try JSONSerialization.data(withJSONObject: object)
        try await task.send(.string(String(decoding: data, as: UTF8.self)))
    }

    private static func persist(_ state: AnisetteV3State) {
        if let data = try? JSONEncoder().encode(state) {
            try? KeychainStore.set(data, service: keychainService, account: keychainAccount)
        }
    }

    private func send(_ request: URLRequest) async throws -> (Data, URLResponse) {
        do {
            return try await URLSession.shared.data(for: request)
        } catch {
            throw AnisetteV3Error.server(error.localizedDescription)
        }
    }

    private static func host(of server: String) -> String {
        URL(string: server)?.host ?? server
    }
}
