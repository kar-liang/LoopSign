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
    /// 描述文件内嵌的开发证书（DER）。签名证书不在其中时 installd 会以
    /// 证书/描述文件不匹配拒绝安装（2026-12-18 0.1.27 首装前审计）。
    var developerCertificates: [Data] = []
    var rawData: Data

    var isExpired: Bool { expirationDate <= Date() }

    /// 描述文件是否包含指定证书（DER 逐字节比对）。
    func containsCertificate(der: Data) -> Bool {
        developerCertificates.contains(der)
    }

    private enum CodingKeys: String, CodingKey {
        case name, uuid, teamIdentifier, teamName, appIDName, applicationIdentifier
        case expirationDate, creationDate, provisionedDevices, getTaskAllow
        case entitlements, developerCertificates, rawData
    }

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
    /// 旧存档没有 developerCertificates 键，解码时容错为 []。
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        name = try container.decode(String.self, forKey: .name)
        uuid = try container.decode(String.self, forKey: .uuid)
        teamIdentifier = try container.decode(String.self, forKey: .teamIdentifier)
        teamName = try container.decodeIfPresent(String.self, forKey: .teamName)
        appIDName = try container.decodeIfPresent(String.self, forKey: .appIDName)
        applicationIdentifier = try container.decodeIfPresent(String.self, forKey: .applicationIdentifier)
        expirationDate = try container.decode(Date.self, forKey: .expirationDate)
        creationDate = try container.decodeIfPresent(Date.self, forKey: .creationDate)
        provisionedDevices = try container.decode([String].self, forKey: .provisionedDevices)
        getTaskAllow = try container.decode(Bool.self, forKey: .getTaskAllow)
        entitlements = try container.decode([String: String].self, forKey: .entitlements)
        developerCertificates = try container.decodeIfPresent([Data].self, forKey: .developerCertificates) ?? []
        rawData = try container.decode(Data.self, forKey: .rawData)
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
            developerCertificates: plist["DeveloperCertificates"] as? [Data] ?? [],
            rawData: data
        )
    }

    static func parse(fileURL: URL) throws -> ProvisioningProfile {
        try parse(try Data(contentsOf: fileURL))
    }
}
