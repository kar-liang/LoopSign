import XCTest
@testable import LoopSign

/// 多账号：账号条目持久化与项目签名账号设置。
final class MultiAccountTests: XCTestCase {
    func testAccountEntryRoundtrip() throws {
        let entries = [
            AppleIDSession.AccountEntry(appleID: "a@example.com", teamID: "TEAM1"),
            AppleIDSession.AccountEntry(appleID: "b@example.com"),
        ]
        let data = try JSONEncoder().encode(entries)
        let decoded = try JSONDecoder().decode([AppleIDSession.AccountEntry].self, from: data)
        XCTAssertEqual(decoded.count, 2)
        XCTAssertEqual(decoded[0].teamID, "TEAM1")
        XCTAssertEqual(decoded[1].teamID, "")
        XCTAssertEqual(decoded[0].id, "a@example.com")
    }

    func testProjectSettingsAccountDefaults() {
        let settings = ProjectSignSettings()
        XCTAssertEqual(settings.appleID, "")
        XCTAssertEqual(settings.teamID, "")
    }

    func testProjectSettingsDecodeLegacyJSON() throws {
        // 旧版 projects.json 没有 appleID/teamID 字段：解码应回退默认空串而不是失败
        let json = #"{"customBundleID":"com.example.x","enableFileSharing":true}"#
        let decoded = try JSONDecoder().decode(ProjectSignSettings.self, from: Data(json.utf8))
        XCTAssertEqual(decoded.customBundleID, "com.example.x")
        XCTAssertEqual(decoded.appleID, "")
        XCTAssertEqual(decoded.teamID, "")
    }
}
