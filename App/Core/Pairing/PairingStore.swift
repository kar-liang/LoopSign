import Foundation
import Observation

enum PairingKind: String, Codable {
    case remote     // iOS 17+ RemotePairing 配对文件（RSD）
    case legacy     // 旧版 lockdown 配对文件
    case unknown
}

struct PairingInfo: Codable, Equatable {
    var kind: PairingKind
    var udid: String
    var hostID: String?
    var importedAt: Date
    var fileName: String
    var plistKeys: [String]
}

enum PairingError: LocalizedError {
    case invalidFormat
    case missingIdentity

    var errorDescription: String? {
        switch self {
        case .invalidFormat: return "配对文件不是有效的 plist。"
        case .missingIdentity: return "配对文件缺少设备标识字段（udid / 证书）。"
        }
    }
}

/// 配对文件存储：放在 App Group 容器，供回环安装与续签使用。
@MainActor
@Observable
final class PairingStore {
    private(set) var info: PairingInfo?
    var lastError: String?

    private let fileURL = SharedContainer.fileURL(LoopbackConstants.pairingFileName)

    init() {
        load()
    }

    func load() {
        guard let data = try? Data(contentsOf: fileURL),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            info = nil
            return
        }
        let modified = (try? fileURL.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? Date()
        info = Self.describe(plist: plist, importedAt: modified, fileName: LoopbackConstants.pairingFileName)
    }

    func importFile(from url: URL) throws {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }

        let data = try Data(contentsOf: url)
        guard let plist = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            throw PairingError.invalidFormat
        }
        let described = Self.describe(plist: plist, importedAt: Date(), fileName: url.lastPathComponent)
        guard described.kind != .unknown else { throw PairingError.missingIdentity }
        try data.write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        info = described
        lastError = nil
    }

    func remove() {
        try? FileManager.default.removeItem(at: fileURL)
        info = nil
    }

    func rawData() -> Data? {
        try? Data(contentsOf: fileURL)
    }

    var hasPairing: Bool { info != nil && info?.kind != .unknown }

    private static func describe(plist: [String: Any], importedAt: Date, fileName: String) -> PairingInfo {
        let udid = (plist["udid"] as? String)
            ?? (plist["DeviceUDID"] as? String)
            ?? (plist["UniqueDeviceID"] as? String)
            ?? ""
        let hostID = (plist["host_id"] as? String) ?? (plist["HostID"] as? String)

        var kind: PairingKind = .unknown
        if plist["device_public_key"] != nil || plist["host_public_key"] != nil || plist["udid"] != nil {
            kind = .remote
        } else if plist["DeviceCertificate"] != nil || plist["HostCertificate"] != nil {
            kind = .legacy
        }
        return PairingInfo(kind: kind,
                           udid: udid,
                           hostID: hostID,
                           importedAt: importedAt,
                           fileName: fileName,
                           plistKeys: plist.keys.sorted())
    }
}
