import Foundation

struct IPAMetadata: Equatable, Sendable {
    var appName: String
    var bundleID: String
    var version: String
    var buildNumber: String
    var executableName: String
    var minimumOS: String
    /// 形如 `Payload/Foo.app`
    var mainAppPath: String
}

enum IPAInspectError: LocalizedError {
    case notAnIPA
    case missingInfoPlist
    case malformedInfoPlist

    var errorDescription: String? {
        switch self {
        case .notAnIPA: return "文件不是有效的 IPA 安装包。"
        case .missingInfoPlist: return "IPA 内找不到 Payload/*.app/Info.plist。"
        case .malformedInfoPlist: return "Info.plist 解析失败。"
        }
    }
}

/// 读取 IPA 元信息（不解包整个 IPA）。
enum IPAInspector {
    static func inspect(url: URL) throws -> IPAMetadata {
        let reader = try ZipArchiveReader(url: url)
        guard let infoEntry = reader.firstEntry(where: { entry in
            let parts = entry.name.split(separator: "/")
            return parts.count == 3 && parts[0] == "Payload" && parts[1].hasSuffix(".app") && parts[2] == "Info.plist"
        }) else {
            throw IPAInspectError.missingInfoPlist
        }
        let data = try reader.read(infoEntry)
        guard let plist = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            throw IPAInspectError.malformedInfoPlist
        }

        let appPath = String(infoEntry.name.dropLast("/Info.plist".count))
        let displayName = (plist["CFBundleDisplayName"] as? String)
            ?? (plist["CFBundleName"] as? String)
            ?? String(appPath.split(separator: "/").last ?? "App")
        let bundleID = plist["CFBundleIdentifier"] as? String ?? ""
        guard !bundleID.isEmpty else { throw IPAInspectError.malformedInfoPlist }

        return IPAMetadata(appName: displayName,
                           bundleID: bundleID,
                           version: plist["CFBundleShortVersionString"] as? String ?? "",
                           buildNumber: "\(plist["CFBundleVersion"] ?? "")",
                           executableName: plist["CFBundleExecutable"] as? String ?? "",
                           minimumOS: plist["MinimumOSVersion"] as? String ?? "",
                           mainAppPath: appPath)
    }
}
