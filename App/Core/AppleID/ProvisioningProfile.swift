import Foundation

/// 描述文件（.mobileprovision）解析结果。
struct ProvisioningProfile: Codable, Equatable {
    var name: String
    var uuid: String
    var teamIdentifier: String
    var teamName: String?
    var appIDName: String?
    var applicationIdentifier: String?
    var expirationDate: Date
    var creationDate: Date?
    var provisionedDevices: [String]
    var getTaskAllow: Bool
    var entitlements: [String: String]
    var rawData: Data

    var isExpired: Bool { expirationDate <= Date() }

    var daysRemaining: Int {
        Int(expirationDate.timeIntervalSinceNow / 86400)
    }

    /// 描述文件里的 application-identifier 是否覆盖目标 Bundle ID。
    func covers(bundleID: String) -> Bool {
        guard let appID = applicationIdentifier else { return false }
        let parts = appID.split(separator: ".", maxSplits: 1).map(String.init)
        guard parts.count == 2 else { return false }
        let pattern = parts[1]
        if pattern == "*" { return true }
        if pattern.hasSuffix(".*") {
            let prefix = String(pattern.dropLast(2))
            return bundleID == prefix || bundleID.hasPrefix(prefix + ".")
        }
        return pattern == bundleID
    }
}

enum ProfileError: LocalizedError {
    case malformed

    var errorDescription: String? {
        switch self {
        case .malformed: return "描述文件格式异常：未找到内嵌的 plist。"
        }
    }
}

extension ProvisioningProfile {
    /// `.mobileprovision` 是 CMS 签名包裹的 XML plist；直接截取 `<?xml ... </plist>` 段解析。
    static func parse(_ data: Data) throws -> ProvisioningProfile {
        guard let start = data.range(of: Data("<?xml".utf8)),
              let end = data.range(of: Data("</plist>".utf8), options: .backwards),
              start.lowerBound < end.lowerBound else {
            throw ProfileError.malformed
        }
        let plistData = Data(data[start.lowerBound..<end.upperBound])
        guard let plist = try PropertyListSerialization.propertyList(from: plistData, format: nil) as? [String: Any] else {
            throw ProfileError.malformed
        }
        guard let expiration = plist["ExpirationDate"] as? Date else {
            throw ProfileError.malformed
        }

        let rawEntitlements = plist["Entitlements"] as? [String: Any] ?? [:]
        var flattened: [String: String] = [:]
        for (key, value) in rawEntitlements {
            if let string = value as? String {
                flattened[key] = string
            } else if let bool = value as? Bool {
                flattened[key] = bool ? "true" : "false"
            } else if let array = value as? [String] {
                flattened[key] = array.joined(separator: ",")
            } else if let number = value as? NSNumber {
                flattened[key] = number.stringValue
            }
        }

        return ProvisioningProfile(
            name: plist["Name"] as? String ?? "Unknown",
            uuid: plist["UUID"] as? String ?? "",
            teamIdentifier: (plist["TeamIdentifier"] as? [String])?.first ?? "",
            teamName: plist["TeamName"] as? String,
            appIDName: plist["AppIDName"] as? String,
            applicationIdentifier: rawEntitlements["application-identifier"] as? String,
            expirationDate: expiration,
            creationDate: plist["CreationDate"] as? Date,
            provisionedDevices: plist["ProvisionedDevices"] as? [String] ?? [],
            getTaskAllow: (rawEntitlements["get-task-allow"] as? Bool) ?? false,
            entitlements: flattened,
            rawData: data
        )
    }

    static func parse(fileURL: URL) throws -> ProvisioningProfile {
        try parse(try Data(contentsOf: fileURL))
    }
}
