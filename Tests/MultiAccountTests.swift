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

    func testCanonicalAppleIDMatchesExistingCaseInsensitively() {
        // 命中已有账号：沿用其原始写法，不新建重复条目
        XCTAssertEqual(AppleIDSession.canonicalAppleID(input: "A@Example.COM", existing: ["a@example.com"]), "a@example.com")
        XCTAssertEqual(AppleIDSession.canonicalAppleID(input: "  a@example.com  ", existing: ["A@Example.com"]), "A@Example.com")
        // 未命中：trim 后小写作为新账号规范形
        XCTAssertEqual(AppleIDSession.canonicalAppleID(input: " New@Example.com ", existing: ["a@example.com"]), "new@example.com")
        XCTAssertEqual(AppleIDSession.canonicalAppleID(input: "new@example.com", existing: []), "new@example.com")
    }

    func testMigrationDecision() {
        // 已迁移：永不重迁（删光账号后重启不会复活）
        XCTAssertEqual(AppleIDSession.migrationDecision(migrated: true, legacyAccount: "a@example.com", accountsData: .absent), .none)
        // 无旧数据：不迁移
        XCTAssertEqual(AppleIDSession.migrationDecision(migrated: false, legacyAccount: "", accountsData: .absent), .none)
        // 真正的旧版升级（新格式列表从未写过）：迁移
        XCTAssertEqual(AppleIDSession.migrationDecision(migrated: false, legacyAccount: "a@example.com", accountsData: .absent), .migrate)
        // 0.2.3 已迁移过（新格式列表存在，含删光账号的空数组）：只清旧键，不重迁
        XCTAssertEqual(AppleIDSession.migrationDecision(migrated: false, legacyAccount: "a@example.com", accountsData: .decoded), .clearLegacyOnly)
        // 新格式数据损坏：不拿旧 session 覆盖
        XCTAssertEqual(AppleIDSession.migrationDecision(migrated: false, legacyAccount: "a@example.com", accountsData: .corrupt), .clearLegacyOnly)
    }
}
