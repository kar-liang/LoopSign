import XCTest
@testable import LoopSign

/// App ID 选择回归测试：2026-12-18 真机首装卡死于「团队下没有可用的通配 App ID」
/// ——新建个人团队没有通配 ID，须按需创建专属 App ID。
final class AppIDSelectionTests: XCTestCase {
    private func record(_ identifier: String) -> AppIDRecord {
        AppIDRecord(appIDID: "id-\(identifier)", identifier: identifier, name: identifier)
    }

    func testWildcardPreferred() {
        let selected = RenewalEngine.selectAppID(from: [record("com.karliang.mangadock"), record("*")],
                                                 bundleID: "com.karliang.mangadock")
        XCTAssertEqual(selected?.identifier, "*")
    }

    func testSuffixWildcardPreferred() {
        let selected = RenewalEngine.selectAppID(from: [record("com.karliang.*")],
                                                 bundleID: "com.karliang.mangadock")
        XCTAssertEqual(selected?.identifier, "com.karliang.*")
    }

    func testExactMatchFallback() {
        let selected = RenewalEngine.selectAppID(from: [record("com.other.app"), record("com.karliang.mangadock")],
                                                 bundleID: "com.karliang.mangadock")
        XCTAssertEqual(selected?.identifier, "com.karliang.mangadock")
    }

    func testNoMatchReturnsNilForCreation() {
        XCTAssertNil(RenewalEngine.selectAppID(from: [record("com.other.app")], bundleID: "com.karliang.mangadock"))
        XCTAssertNil(RenewalEngine.selectAppID(from: [], bundleID: "com.karliang.mangadock"))
    }
}
