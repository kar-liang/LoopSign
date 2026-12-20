import XCTest
@testable import LoopSign

/// 0.2.0 三 Tab 重构：项目导入（解析+图标提取）、删除、图标提取器兜底。
final class ProjectStoreTests: XCTestCase {

    // MARK: - 最小 IPA 构造（stored ZIP）

    private func makeIPA(entries: [(name: String, data: Data)]) throws -> URL {
        var zip = Data()
        var central = Data()
        var offset = 0
        func le16(_ v: Int) -> Data { var x = UInt16(v).littleEndian; return Data(bytes: &x, count: 2) }
        func le32(_ v: Int) -> Data { var x = UInt32(v).littleEndian; return Data(bytes: &x, count: 4) }
        for entry in entries {
            let nameData = Data(entry.name.utf8)
            var local = Data()
            local += le32(0x04034b50); local += le16(20); local += le16(0); local += le16(0)
            local += le16(0); local += le16(0); local += le32(0)
            local += le32(entry.data.count); local += le32(entry.data.count)
            local += le16(nameData.count); local += le16(0)
            local += nameData
            zip += local
            zip += entry.data

            var cd = Data()
            cd += le32(0x02014b50); cd += le16(20); cd += le16(20); cd += le16(0); cd += le16(0)
            cd += le16(0); cd += le16(0); cd += le32(0)
            cd += le32(entry.data.count); cd += le32(entry.data.count)
            cd += le16(nameData.count); cd += le16(0); cd += le16(0); cd += le16(0); cd += le16(0)
            cd += le32(0); cd += le32(offset)
            cd += nameData
            central += cd
            offset += local.count + entry.data.count
        }
        var eocd = Data()
        eocd += le32(0x06054b50); eocd += le16(0); eocd += le16(0)
        eocd += le16(entries.count); eocd += le16(entries.count)
        eocd += le32(central.count); eocd += le32(offset); eocd += le16(0)
        zip += central
        zip += eocd
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("project-test-\(UUID().uuidString).ipa")
        try zip.write(to: url)
        return url
    }

    private func infoPlist(bundleID: String = "com.example.demo", iconFiles: [String] = ["AppIcon60x60"]) -> Data {
        let plist: [String: Any] = [
            "CFBundleDisplayName": "示例应用",
            "CFBundleIdentifier": bundleID,
            "CFBundleShortVersionString": "1.2.3",
            "CFBundleVersion": "45",
            "CFBundleExecutable": "Demo",
            "MinimumOSVersion": "17.0",
            "CFBundleIcons": ["CFBundlePrimaryIcon": ["CFBundleIconFiles": iconFiles]],
        ]
        return try! PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
    }

    private var pngBytes: Data {
        var data = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
        data += Data(repeating: 0xAB, count: 64)
        return data
    }

    private func makeDemoIPA(withIcon: Bool = true, withPlugin: Bool = false) throws -> URL {
        var entries: [(String, Data)] = [
            ("Payload/Demo.app/Info.plist", infoPlist()),
            ("Payload/Demo.app/Demo", Data([0xCF, 0xFA, 0xED, 0xFE])),
        ]
        if withIcon {
            entries.append(("Payload/Demo.app/AppIcon60x60@2x.png", pngBytes))
        }
        if withPlugin {
            entries.append(("Payload/Demo.app/PlugIns/Share.appex/Info.plist", infoPlist(bundleID: "com.example.demo.share")))
            entries.append(("Payload/Demo.app/Watch/DemoWatch.app/Info.plist", infoPlist(bundleID: "com.example.demo.watch")))
        }
        return try makeIPA(entries: entries)
    }

    // MARK: - 测试

    func testImportBuildsRecordWithIcon() throws {
        let url = try makeDemoIPA()
        defer { try? FileManager.default.removeItem(at: url) }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ps-\(UUID().uuidString)")
        let projects = root.appendingPathComponent("Projects")
        let icons = projects.appendingPathComponent("Icons")
        let record = try ProjectStore.copyAndBuildRecord(from: url, projectsDirectory: projects, iconsDirectory: icons, sourceKind: .file)
        XCTAssertEqual(record.appName, "示例应用")
        XCTAssertEqual(record.bundleID, "com.example.demo")
        XCTAssertEqual(record.version, "1.2.3")
        XCTAssertEqual(record.buildNumber, "45")
        XCTAssertEqual(record.pluginCount, 0)
        XCTAssertFalse(record.hasWatchApp)
        XCTAssertNotNil(record.iconRelativePath)
        XCTAssertTrue(FileManager.default.fileExists(atPath: projects.appendingPathComponent("\(record.id.uuidString).ipa").path))
    }

    func testImportCountsPluginsAndWatch() throws {
        let url = try makeDemoIPA(withPlugin: true)
        defer { try? FileManager.default.removeItem(at: url) }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ps-\(UUID().uuidString)")
        let projects = root.appendingPathComponent("Projects")
        let icons = projects.appendingPathComponent("Icons")
        let record = try ProjectStore.copyAndBuildRecord(from: url, projectsDirectory: projects, iconsDirectory: icons, sourceKind: .folder)
        XCTAssertEqual(record.pluginCount, 1)
        XCTAssertTrue(record.hasWatchApp)
    }

    func testImportWithoutIconLeavesNil() throws {
        let url = try makeDemoIPA(withIcon: false)
        defer { try? FileManager.default.removeItem(at: url) }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ps-\(UUID().uuidString)")
        let projects = root.appendingPathComponent("Projects")
        let icons = projects.appendingPathComponent("Icons")
        let record = try ProjectStore.copyAndBuildRecord(from: url, projectsDirectory: projects, iconsDirectory: icons, sourceKind: .url)
        XCTAssertNil(record.iconRelativePath)
    }

    func testImportRejectsNonIPA() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("notipa-\(UUID().uuidString).zip")
        try Data([1, 2, 3]).write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("ps-\(UUID().uuidString)")
        XCTAssertThrowsError(try ProjectStore.copyAndBuildRecord(from: url, projectsDirectory: root, iconsDirectory: root, sourceKind: .file))
    }

    func testIconExtractorRejectsNonPNG() throws {
        let entries: [(String, Data)] = [
            ("Payload/Demo.app/Info.plist", infoPlist()),
            ("Payload/Demo.app/AppIcon60x60@2x.png", Data("not a png".utf8)),
        ]
        let url = try makeIPA(entries: entries)
        defer { try? FileManager.default.removeItem(at: url) }
        let result = IPAIconExtractor.extract(from: url)
        XCTAssertNil(result.iconData)
    }
}
