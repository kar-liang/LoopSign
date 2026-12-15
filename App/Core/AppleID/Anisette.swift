import Foundation
import Observation

/// 一次 anisette 快照（对应 Apple 的 X-Apple-I-MD* 请求头族）。
struct AnisetteHeaders: Codable, Equatable, Sendable {
    var machineID: String
    var oneTimePassword: String
    var routingInfo: String
    var localUserID: String
    var deviceUniqueIdentifier: String
    var serialNumber: String
    var capturedAt: Date
    var source: String

    /// 把 anisette 字段写入 URLRequest 的 Apple 标准请求头。
    func apply(to request: inout URLRequest) {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        formatter.timeZone = TimeZone(secondsFromGMT: 0)

        let offset = TimeZone.current.secondsFromGMT()
        let sign = offset >= 0 ? "+" : "-"
        let absolute = abs(offset)
        let timeZoneString = String(format: "GMT%@%02d%02d", sign, absolute / 3600, (absolute % 3600) / 60)

        request.setValue(machineID, forHTTPHeaderField: "X-Apple-I-MD")
        request.setValue(oneTimePassword, forHTTPHeaderField: "X-Apple-I-MD-M")
        request.setValue(routingInfo, forHTTPHeaderField: "X-Apple-I-MD-RINFO")
        if !localUserID.isEmpty {
            request.setValue(localUserID, forHTTPHeaderField: "X-Apple-I-MD-LU")
        }
        request.setValue(deviceUniqueIdentifier, forHTTPHeaderField: "X-Mme-Device-Id")
        request.setValue(serialNumber.isEmpty ? "0" : serialNumber, forHTTPHeaderField: "X-Apple-I-SRL-NO")
        request.setValue(formatter.string(from: Date()), forHTTPHeaderField: "X-Apple-I-Client-Time")
        request.setValue(timeZoneString, forHTTPHeaderField: "X-Apple-I-TimeZone")
        request.setValue("en_US", forHTTPHeaderField: "X-Apple-Locale")
    }
}

/// anisette 仓库：优先本机 AuthKit 实时生成；失败时退回缓存（扩展抓取或上次成功的结果）。
@MainActor
@Observable
final class AnisetteVault {
    private(set) var latest: AnisetteHeaders?
    private(set) var lastError: String?
    private(set) var lastFetchAt: Date?

    private let fileURL = SharedContainer.fileURL(LoopbackConstants.anisetteVaultFileName)

    init() {
        load()
    }

    func load() {
        if let data = try? Data(contentsOf: fileURL),
           let decoded = try? JSONDecoder().decode(AnisetteHeaders.self, from: data) {
            latest = decoded
        }
    }

    /// 取当前可用的 anisette 头。实时值优先，缓存仅在 5 分钟内有效。
    func current() async -> AnisetteHeaders? {
        if let fresh = await fetchOnDevice() {
            latest = fresh
            lastError = nil
            lastFetchAt = Date()
            persist(fresh)
            return fresh
        }
        if let latest, Date().timeIntervalSince(latest.capturedAt) < 300 {
            return latest
        }
        return nil
    }

    /// 外部（如扩展/调试）写入的 anisette 快照。
    func ingest(_ headers: AnisetteHeaders) {
        latest = headers
        persist(headers)
    }

    private func fetchOnDevice() async -> AnisetteHeaders? {
        let box = ErrorBox()
        let headers: AnisetteHeaders? = await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                var error: NSError?
                guard let raw = LSAnisetteFetchOnDevice(&error) else {
                    box.message = error?.localizedDescription ?? "本机 anisette 不可用"
                    continuation.resume(returning: nil)
                    return
                }
                let value = AnisetteHeaders(machineID: raw["machineID"] ?? "",
                                            oneTimePassword: raw["oneTimePassword"] ?? "",
                                            routingInfo: raw["routingInfo"] ?? "0",
                                            localUserID: raw["localUserID"] ?? "",
                                            deviceUniqueIdentifier: raw["deviceUniqueIdentifier"] ?? UUID().uuidString,
                                            serialNumber: raw["serialNumber"] ?? "0",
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

    private func persist(_ headers: AnisetteHeaders) {
        if let data = try? JSONEncoder().encode(headers) {
            try? data.write(to: fileURL, options: [.atomic, .completeFileProtection])
        }
    }
}

private final class ErrorBox: @unchecked Sendable {
    var message: String?
}
