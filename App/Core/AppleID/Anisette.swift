import Foundation
import Observation

/// 配给/登录宣称的设备序列号。原默认 "0" 会被 Apple 在配给阶段大量拒绝；
/// SideInstaller 2.7.3 记录改带 C02000000000 后 30 个新身份全被接受、
/// 不带时 105 个只过 4 个（2026-12-30 千夏同步社区证据）。
/// 已配给的 adi_pb 不受影响；要让新序列号参与配给需清配给状态重配。
enum AnisetteSerial {
    static let value = "C02000000000"
}

/// 一次 anisette 快照（对应 Apple 的 X-Apple-I-MD* 请求头族）。
struct AnisetteHeaders: Codable, Equatable, Sendable {
    /// 机器标识（请求头 X-Apple-I-MD-M）
    var machineID: String
    /// 一次性密码（请求头 X-Apple-I-MD）
    var oneTimePassword: String
    var routingInfo: String
    var localUserID: String
    var deviceUniqueIdentifier: String
    var serialNumber: String
    /// anisette 服务给出的设备描述（X-MMe-Client-Info），本机 AuthKit 没有该字段。
    var clientInfo: String?
    /// 与 clientInfo 配套的 User-Agent（GSA 请求头必须与 ADI 类型一致）。
    var userAgent: String?
    var capturedAt: Date
    var source: String

    /// 实际宣称的序列号：旧缓存里存的 "0" 归一为现行值，避免升级后仍带旧序列号。
    var effectiveSerialNumber: String {
        (serialNumber.isEmpty || serialNumber == "0") ? AnisetteSerial.value : serialNumber
    }

    var clientInfoKind: String {
        guard let clientInfo else { return "on-device" }
        return AnisetteClientInfo(clientInfo: clientInfo, userAgent: userAgent ?? "").kind
    }

    /// 把 anisette 字段写入 URLRequest（开发者服务与 /auth/verify 接口使用）。
    /// GrandSlam 的 init/complete 不走 HTTP 头，anisette 只进 CPD（见 GrandSlamClient）。
    func apply(to request: inout URLRequest) {
        request.setValue(oneTimePassword, forHTTPHeaderField: "X-Apple-I-MD")
        request.setValue(machineID, forHTTPHeaderField: "X-Apple-I-MD-M")
        request.setValue(routingInfo, forHTTPHeaderField: "X-Apple-I-MD-RINFO")
        if !localUserID.isEmpty {
            request.setValue(localUserID, forHTTPHeaderField: "X-Apple-I-MD-LU")
        }
        request.setValue(deviceUniqueIdentifier, forHTTPHeaderField: "X-Mme-Device-Id")
        request.setValue(effectiveSerialNumber, forHTTPHeaderField: "X-Apple-I-SRL-NO")
        if let clientInfo, !clientInfo.isEmpty {
            request.setValue(AnisetteClientInfo.normalizedForApple(clientInfo), forHTTPHeaderField: "X-MMe-Client-Info")
        }
        if let userAgent, !userAgent.isEmpty {
            request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        }
    }

    /// GrandSlam CPD 里的 anisette 字段（对齐 isideload get_client_provided_data 的头集合）。
    var cpdFields: [String: String] {
        [
            "X-Mme-Device-Id": deviceUniqueIdentifier,
            "X-Apple-I-MD": oneTimePassword,
            "X-Apple-I-MD-M": machineID,
            "X-Apple-I-SRL-NO": effectiveSerialNumber
        ]
    }
}

/// anisette 仓库：远程 v3 本机配给为主（Windows ADI 服务器），本机 AuthKit 为兜底，
/// 两者都失败才退回 5 分钟内的缓存。60 秒内复用同一份头（OTP 时效足够，避免频繁请求）。
@MainActor
@Observable
final class AnisetteVault {
    private(set) var latest: AnisetteHeaders?
    private(set) var lastError: String?
    private(set) var lastFetchAt: Date?
    private(set) var isProvisioned = false

    private let fileURL = SharedContainer.fileURL(LoopbackConstants.anisetteVaultFileName)
    private let serverDefaultsKey = "anisette.serverURL"
    private var provider: AnisetteV3Provider?
    /// 缓存 provider 时的服务器列表；设置变更导致列表变化时重建 provider，
    /// 否则 App 运行中改服务器不生效。
    private var providerServers: [String] = []

    init() {
        load()
    }

    /// 当前生效的服务器列表：用户填了就只用那一台（不追加默认回退，
    /// 避免回退到其他身份的服务器搅乱判别）；留空按默认顺序回退。
    var servers: [String] {
        Self.serverList(configured: SharedContainer.defaults.string(forKey: serverDefaultsKey) ?? "")
    }

    /// 纯逻辑：由配置值算生效服务器列表（供单测）。
    nonisolated static func serverList(configured: String) -> [String] {
        let trimmed = configured.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return LoopbackConstants.defaultAnisetteServers.map(normalizedServer)
        }
        return [normalizedServer(trimmed)]
    }

    func load() {
        if let data = try? Data(contentsOf: fileURL),
           let decoded = try? JSONDecoder().decode(AnisetteHeaders.self, from: data) {
            latest = decoded
        }
    }

    /// 取当前可用的 anisette 头：60 秒内缓存 → 远程 v3（自动配给）→ 本机 AuthKit → 5 分钟内缓存。
    func current() async -> AnisetteHeaders? {
        if let latest, Date().timeIntervalSince(latest.capturedAt) < 60 {
            return latest
        }
        let provider = v3Provider()
        do {
            let headers = try await provider.headers()
            record(headers)
            isProvisioned = await provider.isProvisioned
            lastError = nil
            return headers
        } catch {
            lastError = error.localizedDescription
            AppLog.warn("anisette", "远程 v3 获取失败：\(error.localizedDescription)")
        }

        if let fresh = await fetchOnDevice() {
            record(fresh)
            return fresh
        }

        if let latest, Date().timeIntervalSince(latest.capturedAt) < 300 {
            AppLog.warn("anisette", "使用 5 分钟内缓存的 anisette 头")
            return latest
        }
        return nil
    }

    /// GrandSlam 要求 anisette 重同步（Status.hsc == 434）时调用。
    func resync(sim: String) async -> AnisetteHeaders? {
        do {
            let headers = try await v3Provider().headers(sim: sim)
            record(headers)
            lastError = nil
            AppLog.info("anisette", "resync 成功")
            return headers
        } catch {
            lastError = error.localizedDescription
            AppLog.error("anisette", "resync 失败：\(error.localizedDescription)")
            return nil
        }
    }

    /// 手动清除配给状态（设置页入口，用户确认后调用）：删钥匙串 v3-state、
    /// 失效缓存 provider 与头缓存，下次登录用新 identifier 重新配给。
    /// 不自动触发、不改默认行为；日志只记旧 identifier 指纹。
    func clearProvisioningState() {
        let fingerprint = AnisetteV3Provider.clearPersistedState()
        provider = nil
        providerServers = []
        latest = nil
        isProvisioned = false
        lastError = nil
        try? FileManager.default.removeItem(at: fileURL)
        AppLog.info("anisette", "已清除配给状态（旧 identifier 指纹 \(fingerprint ?? "无")），下次登录重新配给")
    }

    /// 外部（如扩展/调试）写入的 anisette 快照。
    func ingest(_ headers: AnisetteHeaders) {
        latest = headers
        persist(headers)
    }

    private func v3Provider() -> AnisetteV3Provider {
        let currentServers = servers
        if let provider, providerServers == currentServers { return provider }
        let configured = SharedContainer.defaults.string(forKey: serverDefaultsKey) ?? ""
        AppLog.info("anisette", "生效服务器列表：\(currentServers.joined(separator: ", "))（配置值：\(configured.isEmpty ? "留空" : configured)）")
        let created = AnisetteV3Provider(servers: currentServers)
        provider = created
        providerServers = currentServers
        return created
    }

    private func record(_ headers: AnisetteHeaders) {
        latest = headers
        lastFetchAt = Date()
        persist(headers)
    }

    // MARK: - 本机 AuthKit（兜底：侧载包通常被 akd 拒绝，仅带完整权限的构建可用）

    private func fetchOnDevice() async -> AnisetteHeaders? {
        let box = ErrorBox()
        let headers: AnisetteHeaders? = await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                var error: NSError?
                guard let raw = LSAnisetteFetchOnDevice(&error) else {
                    box.message = "本机 AuthKit：\(error?.localizedDescription ?? "不可用")"
                    continuation.resume(returning: nil)
                    return
                }
                let value = AnisetteHeaders(machineID: raw["machineID"] ?? "",
                                            oneTimePassword: raw["oneTimePassword"] ?? "",
                                            routingInfo: raw["routingInfo"] ?? "0",
                                            localUserID: raw["localUserID"] ?? "",
                                            deviceUniqueIdentifier: raw["deviceUniqueIdentifier"] ?? UUID().uuidString,
                                            serialNumber: raw["serialNumber"] ?? "0",
                                            clientInfo: nil,
                                            userAgent: nil,
                                            capturedAt: Date(),
                                            source: "on-device")
                continuation.resume(returning: value)
            }
        }
        if let message = box.message {
            // AuthKit 在侧载包上必然失败，只记日志；lastError 保留 v3 的真实失败原因，避免掩盖主路径错误。
            AppLog.warn("anisette", message)
            if lastError == nil {
                lastError = message
            }
        }
        return headers
    }

    // MARK: - Helpers

    /// 规范化服务器地址：强制 https 并去掉尾部斜杠。
    nonisolated static func normalizedServer(_ raw: String) -> String {
        var value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if value.lowercased().hasPrefix("http://") {
            value = "https://" + value.dropFirst("http://".count)
        } else if !value.lowercased().hasPrefix("https://") {
            value = "https://" + value
        }
        while value.hasSuffix("/") { value.removeLast() }
        return value
    }

    private func persist(_ headers: AnisetteHeaders) {
        if let data = try? JSONEncoder().encode(headers) {
            try? data.write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
    }
}

private final class ErrorBox: @unchecked Sendable {
    var message: String?
}
