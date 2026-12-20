import XCTest
import UIKit
@testable import LoopSign

/// 详情签名设置：Bundle ID 改写（含扩展前缀）、应用名、文件访问、
/// 移除跳转、修复文件导入，以及无改动时不重打包。
final class IPAModifierTests: XCTestCase {

    private func makeIPA(entries: [(name: String, data: Data)]) throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("modifier-test-\(UUID().uuidString).ipa")
        try ZipArchiveWriter.write(entries: entries.map { ZipArchiveWriter.Entry(name: $0.name, data: $0.data) }, to: url)
        return url
    }

    private func plistData(_ plist: [String: Any]) -> Data {
        try! PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
    }

    private func mainPlist() -> [String: Any] {
        [
            "CFBundleDisplayName": "示例应用",
            "CFBundleName": "Demo",
            "CFBundleIdentifier": "com.example.demo",
            "CFBundleShortVersionString": "1.0",
            "CFBundleVersion": "1",
            "CFBundleExecutable": "Demo",
            "MinimumOSVersion": "17.0",
            "CFBundleURLTypes": [["CFBundleURLSchemes": ["demo"]]],
            "UTImportedTypeDeclarations": [["UTTypeIdentifier": "com.apple.itunes.ipa"]],
            // Xcode 生成的图标配置：CFBundleIconName 指向 Assets.car
            "CFBundleIcons": [
                "CFBundlePrimaryIcon": [
                    "CFBundleIconFiles": ["AppIcon60x60"],
                    "CFBundleIconName": "AppIcon",
                ],
                "CFBundleAlternateIcons": [
                    "AltIcon": ["CFBundleIconFiles": ["AltIcon60x60"]],
                ],
            ],
            "CFBundleIcons~ipad": [
                "CFBundlePrimaryIcon": [
                    "CFBundleIconFiles": ["AppIcon60x60", "AppIcon76x76"],
                    "CFBundleIconName": "AppIcon",
                ],
            ],
        ]
    }

    private func makeDemoIPA() throws -> URL {
        try makeIPA(entries: [
            ("Payload/Demo.app/Info.plist", plistData(mainPlist())),
            ("Payload/Demo.app/Demo", Data([0xCF, 0xFA, 0xED, 0xFE])),
            ("Payload/Demo.app/PlugIns/Share.appex/Info.plist", plistData([
                "CFBundleIdentifier": "com.example.demo.share",
                "CFBundleExecutable": "Share",
            ])),
            // 扩展里同名图标文件：自定义图标不该动它
            ("Payload/Demo.app/PlugIns/Share.appex/AppIcon60x60@3x.png", Data([0x01, 0x02, 0x03])),
        ])
    }

    private func readPlist(_ url: URL, entry: String) throws -> [String: Any] {
        let reader = try ZipArchiveReader(url: url)
        let data = try reader.read(named: entry)
        return try XCTUnwrap(PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
    }

    func testCustomIconReplacesLooseIconsAndPlist() throws {
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        let icon = UIGraphicsImageRenderer(size: CGSize(width: 1024, height: 1024), format: format).image { context in
            UIColor.red.setFill()
            context.fill(CGRect(x: 0, y: 0, width: 1024, height: 1024))
        }
        let png = try XCTUnwrap(icon.pngData())
        var settings = ProjectSignSettings()
        settings.customIconFileName = "custom-test.png"
        let result = try IPAModifier.apply(settings: settings, iconPNG: png, to: try makeDemoIPA())
        defer { try? FileManager.default.removeItem(at: result.url) }
        XCTAssertTrue(result.isTemporary)
        let reader = try ZipArchiveReader(url: result.url)
        let names = Set(reader.entries.map(\.name))
        XCTAssertTrue(names.contains("Payload/Demo.app/AppIcon60x60@3x.png"))
        XCTAssertTrue(names.contains("Payload/Demo.app/AppIcon76x76@2x~ipad.png"))
        let plistEntry = try XCTUnwrap(reader.entries.first { $0.name == "Payload/Demo.app/Info.plist" })
        let plist = try XCTUnwrap(PropertyListSerialization.propertyList(from: try reader.read(plistEntry), format: nil) as? [String: Any])
        let icons = try XCTUnwrap(plist["CFBundleIcons"] as? [String: Any])
        let primary = try XCTUnwrap(icons["CFBundlePrimaryIcon"] as? [String: Any])
        XCTAssertEqual(primary["CFBundleIconFiles"] as? [String], ["AppIcon60x60", "AppIcon76x76", "AppIcon83.5x83.5"])
        // CFBundleIconName 必须去掉，否则系统读 Assets.car 旧图标，散装文件白写
        XCTAssertNil(primary["CFBundleIconName"])
        // 备用图标配置保留
        XCTAssertNotNil(icons["CFBundleAlternateIcons"])
        let ipadIcons = try XCTUnwrap(plist["CFBundleIcons~ipad"] as? [String: Any])
        let ipadPrimary = try XCTUnwrap(ipadIcons["CFBundlePrimaryIcon"] as? [String: Any])
        XCTAssertNil(ipadPrimary["CFBundleIconName"])
        let iconEntry = try XCTUnwrap(reader.entries.first { $0.name == "Payload/Demo.app/AppIcon60x60@3x.png" })
        let decoded = try XCTUnwrap(UIImage(data: try reader.read(iconEntry)))
        XCTAssertEqual(decoded.size.width, 180, accuracy: 0.5)
        // 扩展里的同名图标文件未被替换
        let appexIcon = try XCTUnwrap(reader.entries.first { $0.name == "Payload/Demo.app/PlugIns/Share.appex/AppIcon60x60@3x.png" })
        XCTAssertEqual(try reader.read(appexIcon), Data([0x01, 0x02, 0x03]))
    }

    func testNoEditsReturnsOriginal() throws {
        let url = try makeDemoIPA()
        defer { try? FileManager.default.removeItem(at: url) }
        let result = try IPAModifier.apply(settings: ProjectSignSettings(), to: url)
        XCTAssertFalse(result.isTemporary)
        XCTAssertEqual(result.url, url)
        XCTAssertEqual(result.metadata.bundleID, "com.example.demo")
    }

    func testBundleIDRewriteCoversExtensions() throws {
        let url = try makeDemoIPA()
        defer { try? FileManager.default.removeItem(at: url) }
        var settings = ProjectSignSettings()
        settings.customBundleID = "com.example.demo.BXF64JJ58R"
        let result = try IPAModifier.apply(settings: settings, to: url)
        defer { try? FileManager.default.removeItem(at: result.url) }
        XCTAssertTrue(result.isTemporary)
        XCTAssertEqual(result.metadata.bundleID, "com.example.demo.BXF64JJ58R")
        let appex = try readPlist(result.url, entry: "Payload/Demo.app/PlugIns/Share.appex/Info.plist")
        XCTAssertEqual(appex["CFBundleIdentifier"] as? String, "com.example.demo.BXF64JJ58R.share")
    }

    func testNameAndToggles() throws {
        let url = try makeDemoIPA()
        defer { try? FileManager.default.removeItem(at: url) }
        var settings = ProjectSignSettings()
        settings.customAppName = "新名字"
        settings.enableFileSharing = true
        settings.removeURLSchemes = true
        settings.fixFileImport = true
        let result = try IPAModifier.apply(settings: settings, to: url)
        defer { try? FileManager.default.removeItem(at: result.url) }
        let plist = try readPlist(result.url, entry: "Payload/Demo.app/Info.plist")
        XCTAssertEqual(plist["CFBundleDisplayName"] as? String, "新名字")
        XCTAssertEqual(plist["CFBundleName"] as? String, "新名字")
        XCTAssertEqual(plist["UIFileSharingEnabled"] as? Bool, true)
        XCTAssertEqual(plist["LSSupportsOpeningDocumentsInPlace"] as? Bool, true)
        XCTAssertNil(plist["CFBundleURLTypes"])
        XCTAssertNil(plist["UTImportedTypeDeclarations"])
        XCTAssertNotNil(plist["CFBundleDocumentTypes"])
    }

    func testModifiedIPAStillInspectable() throws {
        let url = try makeDemoIPA()
        defer { try? FileManager.default.removeItem(at: url) }
        var settings = ProjectSignSettings()
        settings.customBundleID = "com.example.renamed"
        let result = try IPAModifier.apply(settings: settings, to: url)
        defer { try? FileManager.default.removeItem(at: result.url) }
        let metadata = try IPAInspector.inspect(url: result.url)
        XCTAssertEqual(metadata.bundleID, "com.example.renamed")
        XCTAssertEqual(metadata.appName, "示例应用")
    }
}
