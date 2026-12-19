import Foundation

/// 从 IPA 中提取展示用图标与结构信息（插件数、Watch App）。
/// 只读 ZIP 目录与少量条目，不解包整个 IPA。
enum IPAIconExtractor {
    struct Result: Sendable {
        var iconData: Data?
        var pluginCount: Int
        var hasWatchApp: Bool
    }

    static func extract(from url: URL) -> Result {
        guard let reader = try? ZipArchiveReader(url: url) else {
            return Result(iconData: nil, pluginCount: 0, hasWatchApp: false)
        }
        return extract(reader: reader)
    }

    static func extract(reader: ZipArchiveReader) -> Result {
        let pluginCount = reader.entries.filter { entry in
            entry.name.contains("/PlugIns/") && entry.name.hasSuffix(".appex/Info.plist")
        }.count
        let hasWatch = reader.entries.contains { entry in
            entry.name.contains("/Watch/") && entry.name.hasSuffix(".app/Info.plist")
        }
        return Result(iconData: iconData(reader: reader), pluginCount: pluginCount, hasWatchApp: hasWatch)
    }

    /// 图标候选顺序：Info.plist 声明的 CFBundleIconFiles（含 @2x/@3x 变体）
    /// → 常见散装图标名 → Payload 下任意 AppIcon*.png。取可读且体积合理者中最大的一张。
    private static func iconData(reader: ZipArchiveReader) -> Data? {
        guard let infoEntry = reader.firstEntry(where: { entry in
            let parts = entry.name.split(separator: "/")
            return parts.count == 3 && parts[0] == "Payload" && parts[1].hasSuffix(".app") && parts[2] == "Info.plist"
        }) else { return nil }
        let appPath = String(infoEntry.name.dropLast("/Info.plist".count))

        var candidates: [String] = []
        var iconName: String?
        if let data = try? reader.read(infoEntry),
           let plist = (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any] {
            var iconFiles: [String] = []
            if let icons = plist["CFBundleIcons"] as? [String: Any],
               let primary = icons["CFBundlePrimaryIcon"] as? [String: Any] {
                if let files = primary["CFBundleIconFiles"] as? [String] {
                    iconFiles = files
                }
                iconName = primary["CFBundleIconName"] as? String
            }
            if iconFiles.isEmpty, let files = plist["CFBundleIconFiles"] as? [String] {
                iconFiles = files
            }
            for base in iconFiles {
                candidates.append("\(appPath)/\(base)@3x.png")
                candidates.append("\(appPath)/\(base)@2x.png")
                candidates.append("\(appPath)/\(base).png")
            }
        }
        candidates += [
            "\(appPath)/AppIcon60x60@3x.png",
            "\(appPath)/AppIcon60x60@2x.png",
            "\(appPath)/AppIcon76x76@2x~ipad.png",
            "\(appPath)/AppIcon83.5x83.5@2x~ipad.png",
        ]

        var best: Data?
        for name in candidates {
            guard let entry = reader.entry(named: name),
                  entry.uncompressedSize <= 2_000_000,
                  let data = try? reader.read(entry),
                  isPNG(data) else { continue }
            if best == nil || data.count > best!.count { best = data }
            if data.count > 100_000 { return data }
        }
        if let best { return best }

        // 兜底：主 App 目录下任意 AppIcon*.png
        let fallback = reader.entries
            .filter { $0.name.hasPrefix("\(appPath)/AppIcon") && $0.name.hasSuffix(".png") && $0.uncompressedSize <= 2_000_000 }
            .sorted { $0.uncompressedSize > $1.uncompressedSize }
        for entry in fallback {
            if let data = try? reader.read(entry), isPNG(data) { return data }
        }

        // 兜底：图标只在 Assets.car 里（无散装 PNG 的包，如 Icon Composer 产物）
        if let carEntry = reader.entry(named: "\(appPath)/Assets.car"),
           carEntry.uncompressedSize <= 128_000_000,
           let carData = try? reader.read(carEntry) {
            return AssetsCarIconExtractor.iconData(carData: carData, preferredIconName: iconName)
        }
        return nil
    }

    private static func isPNG(_ data: Data) -> Bool {
        data.count > 8 && data.prefix(8).elementsEqual([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
    }
}
