import Foundation
import Observation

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
    /// 远程 anisette 服务给出的设备描述（X-MMe-Client-Info），本机 AuthKit 没有该字段。
    var clientInfo: String?
    var capturedAt: Date
    var source: String

    /// 把 anisette 字段写入 URLRequest 的 Apple 标准请求头。
    /// 注意方向：X-Apple-I-MD 放 oneTimePassword，X-Apple-I-MD-M 放 machineID。
    func apply(to request: inout URLRequest) {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        formatter.timeZone = TimeZone(secondsFromGMT: 0)

        let offset = TimeZone.current.secondsFromGMT()
        let sign = offset >= 0 ? "+" : "-"
        let absolute = abs(offset)
        let timeZoneString = String(format: "GMT%@%02d%02d", sign, absolute / 3600, (absolute % 3600) / 60)

        request.setValue(oneTimePassword, forHTTPHeaderField: "X-Apple-I-MD")
        request.setValue(machineID, forHTTPHeaderField: "X-Apple-I-MD-M")
        request.setValue(routingInfo, forHTTPHeaderField: "X-Apple-I-MD-RINFO")
        if !localUserID.isEmpty {
            request.setValue(localUserID, forHTTPHeaderField: "X-Apple-I-MD-LU")
        }
        request.setValue(deviceUniqueIdentifier, forHTTPHeaderField: "X-Mme-Device-Id")
        request.setValue(serialNumber.isEmpty ? "0" : serialNumber, forHTTPHeaderField: "X-Apple-I-SRL-NO")
        request.setValue(formatter.string(from: Date()), forHTTPHeaderField: "X-Apple-I-Client-Time")
        request.setValue(timeZoneString, forHTTPHeaderField: "X-Apple-I-TimeZone")
        request.setValue("en_US", forHTTPHeaderField: "X-Apple-Locale")
        if let clientInfo, !clientInfo.isEmpty {
            request.setValue(clientInfo, forHTTPHeaderField: "X-MMe-Client-Info")
        }
    }
}

/// anisette 仓库：优先本机 AuthKit 实时生成；失败时改用远程 anisette 服务（anisette-v3 的 v1 接口 `GET /`）；
/// 两者都失败才退回 5 分钟内的缓存。
@MainActor
@Observable
final class AnisetteVault {
    private(set) var latest: AnisetteHeaders?
    private(set) var lastError: String?
    private(set) var lastFetchAt: Date?

    private let fileURL = SharedContainer.fileURL(LoopbackConstants.anisetteVaultFileName)
    private let serverDefaultsKey = "anisette.serverURL"

    init() {
        load()
    }

    /// 当前生效的远程 anisette 服务地址（设置留空时用默认公共服务）。
    var configuredServerURL: String {
        let raw = (SharedContainer.defaults.string(forKey: serverDefaultsKey) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return raw.isEmpty ? LoopbackConstants.defaultAnisetteServer : raw
    }

    func load() {
        if let data = try? Data(contentsOf: fileURL),
           let decoded = try? JSONDecoder().decode(AnisetteHeaders.self, from: data) {
            latest = decoded
        }
    }

    /// 取当前可用的 anisette 头：本机 AuthKit → 远程服务 → 5 分钟内缓存。
    func current() async -> AnisetteHeaders? {
        if let fresh = await fetchOnDevice() {
            record(fresh)
            lastError = nil
            return fresh
        }
        let deviceError = lastError

        if let remote = await fetchRemote() {
            record(remote)
            lastError = nil
            return remote
        }
        let remoteError = lastError

        if let latest, Date().timeIntervalSince(latest.capturedAt) < 300 {
            return latest
        }
        lastError = [deviceError, remoteError].compactMap { $0 }.joined(separator: "；")
        return nil
    }

    /// 外部（如扩展/调试）写入的 anisette 快照。
    func ingest(_ headers: AnisetteHeaders) {
        latest = headers
        persist(headers)
    }

    private func record(_ headers: AnisetteHeaders) {
        latest = headers
        lastFetchAt = Date()
        persist(headers)
    }

    // MARK: - 本机 AuthKit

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
                                            capturedAt: Date(),
                                            source: "on-device")
                continuation.resume(returning: value)
            }
        }
        if let message = box.message {
            lastError = message
        }
        return headers
    }

    // MARK: - 远程 anisette 服务（anisette-v3-server v1：GET / 返回 X-Apple-I-MD* JSON）

    private func fetchRemote() async -> AnisetteHeaders? {
        let base = Self.normalized(configuredServerURL)
        guard let url = URL(string: base) else {
            lastError = "远程 anisette：服务地址无效（\(configuredServerURL)）"
            return nil
        }
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.timeoutInterval = 15
        request.setValue("application/json", forHTTPHeaderField: "Accept")

        do {
            let (data, response) = try await URLSession.shared.data(for: request)
            guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
                lastError = "远程 anisette：HTTP \((response as? HTTPURLResponse)?.statusCode ?? 0)"
                return nil
            }
            guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let oneTimePassword = json["X-Apple-I-MD"] as? String, !oneTimePassword.isEmpty,
                  let machineID = json["X-Apple-I-MD-M"] as? String, !machineID.isEmpty else {
                lastError = "远程 anisette：响应缺少 X-Apple-I-MD / X-Apple-I-MD-M"
                return nil
            }
            return AnisetteHeaders(machineID: machineID,
                                   oneTimePassword: oneTimePassword,
                                   routingInfo: (json["X-Apple-I-MD-RINFO"] as? String) ?? "0",
                                   localUserID: (json["X-Apple-I-MD-LU"] as? String) ?? "",
                                   deviceUniqueIdentifier: (json["X-Mme-Device-Id"] as? String) ?? UUID().uuidString,
                                   serialNumber: (json["X-Apple-I-SRL-NO"] as? String) ?? "0",
                                   clientInfo: json["X-MMe-Client-Info"] as? String,
                                   capturedAt: Date(),
                                   source: "remote")
        } catch {
            lastError = "远程 anisette：\(error.localizedDescription)"
            return nil
        }
    }

    private static func normalized(_ raw: String) -> String {
        var value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if !value.contains("://") { value = "https://" + value }
        while value.hasSuffix("/") { value.removeLast() }
        return value
    }

    private func persist(_ headers: AnisetteHeaders) {
        if let data = try? JSONEncoder().encode(headers) {
            try? data.write(to: fileURL, options: [.atomic, .completeFileProtection])
        }
    }
}

private final class ErrorBox: @unchecked Sendable {
    var message: String?
}
