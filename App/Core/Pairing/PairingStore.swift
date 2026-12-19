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
    case material(String)

    var errorDescription: String? {
        switch self {
        case .invalidFormat: return "配对文件不是有效的 plist。"
        case .missingIdentity: return "配对文件缺少设备标识字段（udid / 证书）。"
        case .material(let detail): return detail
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
        // RP 配对文件严格校验：含 private_key 迹象的文件必须通过 RpPairingMaterial 校验，
        // 缺字段在导入时就报具体缺哪个，不拖到安装步。
        if plist["private_key"] != nil || plist["e_private_key"] != nil {
            do {
                _ = try RpPairingMaterial.parse(plist: plist)
            } catch let error as RpPairingMaterial.MaterialError {
                throw PairingError.material(error.localizedDescription)
            }
        }
        let described = Self.describe(plist: plist, importedAt: Date(), fileName: url.lastPathComponent)
        guard described.kind != .unknown else { throw PairingError.missingIdentity }
        AppLog.info("install", "配对文件导入：kind=\(described.kind.rawValue)，键 \(described.plistKeys.joined(separator: ","))")
        try data.write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        info = described
        lastError = nil
    }


    /// 保存本机配对生成的材料（pair-setup 成功后调用），与导入走同一存储与校验。
    func save(material: RpPairingMaterial) throws {
        let data = try material.plistData()
        let plist = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] ?? [:]
        let described = Self.describe(plist: plist, importedAt: Date(), fileName: LoopbackConstants.pairingFileName)
        guard described.kind == .remote else { throw PairingError.material("生成的配对材料未通过严格校验") }
        try data.write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        info = described
        lastError = nil
        AppLog.info("install", "本机配对材料已保存：identifier=\(material.identifier)")
    }

    /// UDID 形式校验：现代 UDID（8-16 十六进制）或旧式 40 位十六进制才算 UDID。
    /// UUID 形式（8-4-4-4-12，如 RSD 握手 UUID）不是 UDID，拒绝记录：
    /// 误记会让注册设备与描述文件对不上真机（2026-12-18 真机证伪 C-10）。
    nonisolated static func isValidUDID(_ value: String) -> Bool {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.count == 40, trimmed.allSatisfy({ $0.isHexDigit }) { return true }
        let parts = trimmed.split(separator: "-", omittingEmptySubsequences: false)
        guard parts.count == 2, parts[0].count == 8, parts[1].count == 16 else { return false }
        return parts.allSatisfy { $0.allSatisfy { $0.isHexDigit } }
    }

    func recordDeviceUDID(_ udid: String) {
        guard Self.isValidUDID(udid) else {
            AppLog.warn("install", "拒绝记录非 UDID 形式的值：\(udid)")
            return
        }
        guard info?.udid != udid,
              let data = rawData(),
              var plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            return
        }
        plist["udid"] = udid
        guard let out = try? PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0) else { return }
        try? out.write(to: fileURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        load()
        AppLog.info("install", "已记录设备 UDID：\(udid)")
    }

    func remove() {
        try? FileManager.default.removeItem(at: fileURL)
        info = nil
    }

    func rawData() -> Data? {
        try? Data(contentsOf: fileURL)
    }

    var hasPairing: Bool { info != nil && info?.kind != .unknown }

    /// 已导入的 RP 配对材料（严格校验通过才有值），供安装通道使用。
    var material: RpPairingMaterial? {
        guard let data = rawData() else { return nil }
        return try? RpPairingMaterial.parse(data)
    }

    private static func describe(plist: [String: Any], importedAt: Date, fileName: String) -> PairingInfo {
        let udid = (plist["udid"] as? String)
            ?? (plist["DeviceUDID"] as? String)
            ?? (plist["UniqueDeviceID"] as? String)
            ?? ""
        let hostID = (plist["host_id"] as? String) ?? (plist["HostID"] as? String)

        var kind: PairingKind = .unknown
        // remote 只认严格校验通过的 RP 材料；udid/host_public_key 不是判定依据。
        if (try? RpPairingMaterial.parse(plist: plist)) != nil {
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
