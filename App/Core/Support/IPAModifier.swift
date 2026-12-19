import Foundation

/// 项目级签名设置（详情页可改，续签时复用同一套）。
struct ProjectSignSettings: Codable, Equatable, Hashable, Sendable {
    /// 自定义 Bundle ID；留空用原包的。改成 SideKite 的带后缀 ID 可覆盖其副本保数据。
    var customBundleID: String = ""
    /// 自定义应用名；留空用原名。
    var customAppName: String = ""
    /// 已签名 IPA 的输出文件名（不含 .ipa）；留空自动生成。
    var outputFileName: String = ""
    /// 开启文件访问：UIFileSharingEnabled + LSSupportsOpeningDocumentsInPlace。
    var enableFileSharing: Bool = false
    /// 移除应用跳转：删 CFBundleURLTypes（URL Scheme）。
    var removeURLSchemes: Bool = false
    /// 修复文件导入：移除毒化类型匹配的 com.apple.itunes.ipa 导入类型重声明，
    /// 并在缺失时补通用文档类型（2026-12-18 选择器全灰的同款坑）。
    var fixFileImport: Bool = false
    /// 本项目固定使用的开发团队；留空跟随账号当前选中的团队。
    var teamID: String = ""
    /// 本项目固定使用的签名账号；留空用当前活动账号。
    var appleID: String = "" 

    var hasEdits: Bool {
        !customBundleID.trimmingCharacters(in: .whitespaces).isEmpty
            || !customAppName.trimmingCharacters(in: .whitespaces).isEmpty
            || enableFileSharing || removeURLSchemes || fixFileImport
    }

    /// 旧版 JSON 缺新字段时回退默认值，避免整份 projects.json 解码失败丢项目。
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        customBundleID = try container.decodeIfPresent(String.self, forKey: .customBundleID) ?? ""
        customAppName = try container.decodeIfPresent(String.self, forKey: .customAppName) ?? ""
        outputFileName = try container.decodeIfPresent(String.self, forKey: .outputFileName) ?? ""
        enableFileSharing = try container.decodeIfPresent(Bool.self, forKey: .enableFileSharing) ?? false
        removeURLSchemes = try container.decodeIfPresent(Bool.self, forKey: .removeURLSchemes) ?? false
        fixFileImport = try container.decodeIfPresent(Bool.self, forKey: .fixFileImport) ?? false
        teamID = try container.decodeIfPresent(String.self, forKey: .teamID) ?? ""
        appleID = try container.decodeIfPresent(String.self, forKey: .appleID) ?? ""
    }

    init() {}

    func effectiveBundleID(original: String) -> String {
        let custom = customBundleID.trimmingCharacters(in: .whitespaces)
        return custom.isEmpty ? original : custom
    }
}

/// 签名前按设置改 IPA：改 Info.plist（主 App + 扩展/Watch 的 Bundle ID 前缀），
/// 重打包到临时文件，返回生效后的元信息。无改动时直接返回原文件。
enum IPAModifier {
    struct Result {
        var url: URL
        var metadata: IPAMetadata
        var isTemporary: Bool
    }

    static func apply(settings: ProjectSignSettings, to ipaURL: URL) throws -> Result {
        let original = try IPAInspector.inspect(url: ipaURL)
        guard settings.hasEdits else {
            return Result(url: ipaURL, metadata: original, isTemporary: false)
        }
        let newBundleID = settings.effectiveBundleID(original: original.bundleID)
        let reader = try ZipArchiveReader(url: ipaURL)
        var entries: [ZipArchiveWriter.Entry] = []
        entries.reserveCapacity(reader.entries.count)
        for entry in reader.entries {
            var data = try reader.read(entry)
            if isInfoPlist(entry.name) {
                data = try editedPlist(data,
                                       entryName: entry.name,
                                       mainAppPath: original.mainAppPath,
                                       oldBundleID: original.bundleID,
                                       newBundleID: newBundleID,
                                       settings: settings)
            }
            entries.append(ZipArchiveWriter.Entry(name: entry.name, data: data))
        }
        let output = FileManager.default.temporaryDirectory
            .appendingPathComponent("loopsign-modified-\(UUID().uuidString).ipa")
        try ZipArchiveWriter.write(entries: entries, to: output)
        let metadata = try IPAInspector.inspect(url: output)
        AppLog.info("sign", "IPA 已按签名设置改包：Bundle ID \(original.bundleID) → \(metadata.bundleID)")
        return Result(url: output, metadata: metadata, isTemporary: true)
    }

    private static func isInfoPlist(_ name: String) -> Bool {
        name.hasSuffix("Info.plist") && name.hasPrefix("Payload/")
    }

    private static func editedPlist(_ data: Data,
                                    entryName: String,
                                    mainAppPath: String,
                                    oldBundleID: String,
                                    newBundleID: String,
                                    settings: ProjectSignSettings) throws -> Data {
        guard var plist = (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any] else {
            return data
        }
        let isMainApp = entryName == "\(mainAppPath)/Info.plist"

        // Bundle ID：主 App 直接替换；扩展/Watch 按旧 ID 前缀替换
        if newBundleID != oldBundleID, let current = plist["CFBundleIdentifier"] as? String {
            if isMainApp {
                plist["CFBundleIdentifier"] = newBundleID
            } else if current == oldBundleID {
                plist["CFBundleIdentifier"] = newBundleID
            } else if current.hasPrefix(oldBundleID + ".") {
                plist["CFBundleIdentifier"] = newBundleID + current.dropFirst(oldBundleID.count)
            }
        }

        if let companion = plist["WKCompanionAppBundleIdentifier"] as? String,
           newBundleID != oldBundleID {
            if companion == oldBundleID {
                plist["WKCompanionAppBundleIdentifier"] = newBundleID
            } else if companion.hasPrefix(oldBundleID + ".") {
                plist["WKCompanionAppBundleIdentifier"] = newBundleID + companion.dropFirst(oldBundleID.count)
            }
        }

        if isMainApp {
            let name = settings.customAppName.trimmingCharacters(in: .whitespaces)
            if !name.isEmpty {
                plist["CFBundleDisplayName"] = name
                plist["CFBundleName"] = name
            }
            if settings.enableFileSharing {
                plist["UIFileSharingEnabled"] = true
                plist["LSSupportsOpeningDocumentsInPlace"] = true
            }
            if settings.removeURLSchemes {
                plist.removeValue(forKey: "CFBundleURLTypes")
            }
            if settings.fixFileImport {
                if var imported = plist["UTImportedTypeDeclarations"] as? [[String: Any]] {
                    imported.removeAll { ($0["UTTypeIdentifier"] as? String) == "com.apple.itunes.ipa" }
                    if imported.isEmpty {
                        plist.removeValue(forKey: "UTImportedTypeDeclarations")
                    } else {
                        plist["UTImportedTypeDeclarations"] = imported
                    }
                }
                if plist["CFBundleDocumentTypes"] == nil {
                    plist["CFBundleDocumentTypes"] = [[
                        "CFBundleTypeName": "文件",
                        "CFBundleTypeRole": "Viewer",
                        "LSHandlerRank": "Alternate",
                        "LSItemContentTypes": ["public.data"],
                    ]]
                }
                plist["LSSupportsOpeningDocumentsInPlace"] = true
            }
        }

        return try PropertyListSerialization.data(fromPropertyList: plist, format: .binary, options: 0)
    }
}
