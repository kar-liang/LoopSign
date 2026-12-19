import XCTest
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
        ])
    }

    private func readPlist(_ url: URL, entry: String) throws -> [String: Any] {
        let reader = try ZipArchiveReader(url: url)
        let data = try reader.read(named: entry)
        return try XCTUnwrap(PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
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
