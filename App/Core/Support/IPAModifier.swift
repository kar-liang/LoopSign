import Foundation
import UIKit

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
    /// 自定义图标文件名（Projects/Icons 下，1024 PNG）；留空用原包图标。
    var customIconFileName: String = ""

    var hasEdits: Bool {
        !customBundleID.trimmingCharacters(in: .whitespaces).isEmpty
            || !customAppName.trimmingCharacters(in: .whitespaces).isEmpty
            || enableFileSharing || removeURLSchemes || fixFileImport
            || !customIconFileName.isEmpty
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
        customIconFileName = try container.decodeIfPresent(String.self, forKey: .customIconFileName) ?? ""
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

    static func apply(settings: ProjectSignSettings, iconPNG: Data? = nil, to ipaURL: URL) throws -> Result {
        let original = try IPAInspector.inspect(url: ipaURL)
        guard settings.hasEdits else {
            return Result(url: ipaURL, metadata: original, isTemporary: false)
        }
        let iconFileVariants: [String: Data] = iconPNG.map { Self.iconVariants(from: $0) } ?? [:]
        let newBundleID = settings.effectiveBundleID(original: original.bundleID)
        let reader = try ZipArchiveReader(url: ipaURL)
        var entries: [ZipArchiveWriter.Entry] = []
        entries.reserveCapacity(reader.entries.count)
        var writtenIcons = Set<String>()
        for entry in reader.entries {
            var data = try reader.read(entry)
            if isInfoPlist(entry.name) {
                data = try editedPlist(data,
                                       entryName: entry.name,
                                       mainAppPath: original.mainAppPath,
                                       oldBundleID: original.bundleID,
                                       newBundleID: newBundleID,
                                       settings: settings,
                                       replaceIcon: !iconFileVariants.isEmpty)
            }
            // 只替换主 App 根目录的图标文件，不动扩展/Watch 里同名文件
            let relative = entry.name.dropFirst(original.mainAppPath.count + 1)
            if entry.name.hasPrefix(original.mainAppPath + "/"), !relative.contains("/"),
               let iconData = iconFileVariants[String(relative)] {
                data = iconData
                writtenIcons.insert(String(relative))
            }
            entries.append(ZipArchiveWriter.Entry(name: entry.name, data: data))
        }
        for (name, iconData) in iconFileVariants where !writtenIcons.contains(name) {
            entries.append(ZipArchiveWriter.Entry(name: "\(original.mainAppPath)/\(name)", data: iconData))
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
                                    settings: ProjectSignSettings,
                                    replaceIcon: Bool = false) throws -> Data {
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
            if replaceIcon {
                // 改用包内散装图标文件：必须去掉 CFBundleIconName——它指向
                // Assets.car 里的图标集，留着系统会优先读 CAR 里的旧图标，
                // 散装文件写得再对桌面上也不变。备用图标（AlternateIcons）保留。
                let iconFiles = ["AppIcon60x60", "AppIcon76x76", "AppIcon83.5x83.5"]
                for key in ["CFBundleIcons", "CFBundleIcons~ipad"] {
                    var icons = plist[key] as? [String: Any] ?? [:]
                    if key == "CFBundleIcons~ipad", plist[key] == nil { continue }
                    var primary = icons["CFBundlePrimaryIcon"] as? [String: Any] ?? [:]
                    primary["CFBundleIconFiles"] = iconFiles
                    primary.removeValue(forKey: "CFBundleIconName")
                    icons["CFBundlePrimaryIcon"] = primary
                    plist[key] = icons
                }
                // 老式顶层 CFBundleIconFiles 优先级更高，存在时一并改
                if plist["CFBundleIconFiles"] != nil {
                    plist["CFBundleIconFiles"] = iconFiles
                }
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

    /// 把 1024 图标 PNG 缩成各尺寸散装图标文件；键为包内路径后缀（文件名）。
    private static func iconVariants(from png: Data) -> [String: Data] {
        guard let image = UIImage(data: png) else { return [:] }
        let sizes: [(name: String, pixels: CGFloat)] = [
            ("AppIcon60x60@2x.png", 120),
            ("AppIcon60x60@3x.png", 180),
            ("AppIcon76x76@2x~ipad.png", 152),
            ("AppIcon83.5x83.5@2x~ipad.png", 167),
        ]
        var result: [String: Data] = [:]
        for size in sizes {
            let format = UIGraphicsImageRendererFormat()
            format.scale = 1
            format.opaque = true // 图标不能带 alpha 通道，透明处会变黑底
            let renderer = UIGraphicsImageRenderer(size: CGSize(width: size.pixels, height: size.pixels), format: format)
            let rendered = renderer.image { _ in
                image.draw(in: CGRect(x: 0, y: 0, width: size.pixels, height: size.pixels))
            }
            if let data = rendered.pngData() {
                result[size.name] = data
            }
        }
        return result
    }
}
