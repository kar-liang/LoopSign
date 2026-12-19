import XCTest
@testable import LoopSign

/// 0.2.2 测前审计修复的回归测试：项目顺序持久化、重导入合并、旧记录退役判定。
final class ProjectStoreAuditTests: XCTestCase {
    private func project(fileName: String, bundleID: String, importedAt: Date, relativePath: String? = nil) -> ProjectRecord {
        ProjectRecord(fileName: fileName,
                      relativePath: relativePath ?? "Projects/\(fileName).ipa",
                      appName: fileName,
                      bundleID: bundleID,
                      version: "1.0",
                      buildNumber: "1",
                      minimumOS: "17.0",
                      size: 1024,
                      source: .file,
                      importedAt: importedAt)
    }

    func testDecodePreservesPersistedOrder() throws {
        let older = project(fileName: "A", bundleID: "com.example.a", importedAt: Date(timeIntervalSince1970: 100))
        let newer = project(fileName: "B", bundleID: "com.example.b", importedAt: Date(timeIntervalSince1970: 200))
        // 手动排序后落盘的顺序与导入时间序相反，读回应保持落盘顺序
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode([older, newer])
        let decoded = try XCTUnwrap(ProjectStore.decodeProjects(data))
        XCTAssertEqual(decoded.map(\.fileName), ["A", "B"])
    }

    func testUpsertNewProjectGoesFirstAndKeepsOrder() {
        let a = project(fileName: "A", bundleID: "com.example.a", importedAt: Date(timeIntervalSince1970: 100))
        let b = project(fileName: "B", bundleID: "com.example.b", importedAt: Date(timeIntervalSince1970: 200))
        let c = project(fileName: "C", bundleID: "com.example.c", importedAt: Date(timeIntervalSince1970: 300))
        let outcome = ProjectStore.upsertedProjects([a, b], inserting: c)
        XCTAssertEqual(outcome.projects.map(\.fileName), ["C", "A", "B"])
        XCTAssertNil(outcome.replaced)
    }

    func testUpsertReimportKeepsPositionIdentityAndSettings() {
        var original = project(fileName: "A", bundleID: "com.example.a", importedAt: Date(timeIntervalSince1970: 100), relativePath: "Projects/old.ipa")
        original.renamedTitle = "我的 A"
        var settings = ProjectSignSettings()
        settings.customBundleID = "com.example.a.custom"
        original.signSettings = settings
        let b = project(fileName: "B", bundleID: "com.example.b", importedAt: Date(timeIntervalSince1970: 200))

        var reimported = project(fileName: "A", bundleID: "com.example.a", importedAt: Date(timeIntervalSince1970: 999), relativePath: "Projects/new.ipa")
        reimported.version = "2.0"
        let outcome = ProjectStore.upsertedProjects([b, original], inserting: reimported)

        XCTAssertEqual(outcome.projects.map(\.fileName), ["B", "A"], "重导入不改变手动顺序")
        let merged = outcome.projects[1]
        XCTAssertEqual(merged.id, original.id)
        XCTAssertEqual(merged.relativePath, "Projects/old.ipa", "文件路径保持不变，已签记录的 originalIPAPath 继续有效")
        XCTAssertEqual(merged.version, "2.0", "包元数据刷新")
        XCTAssertEqual(merged.renamedTitle, "我的 A")
        XCTAssertEqual(merged.signSettings?.customBundleID, "com.example.a.custom")
        XCTAssertEqual(outcome.replaced?.id, original.id)
    }

    func testSupersededRecordIDs() {
        func record(bundleID: String, path: String, autoRenew: Bool) -> SignedAppRecord {
            var r = SignedAppRecord(name: "X", bundleID: bundleID, originalIPAPath: path,
                                    signedIPAPath: "/signed/\(bundleID).ipa", appleID: "a@example.com",
                                    teamID: "TEAM", profileUUID: "u", profileName: "p",
                                    signedAt: Date(), profileExpiresAt: Date().addingTimeInterval(86400))
            r.autoRenew = autoRenew
            return r
        }
        let current = record(bundleID: "com.example.new", path: "/Projects/x.ipa", autoRenew: true)
        let oldSamePath = record(bundleID: "com.example.old", path: "/Projects/x.ipa", autoRenew: true)
        let oldAlreadyOff = record(bundleID: "com.example.older", path: "/Projects/x.ipa", autoRenew: false)
        let otherPath = record(bundleID: "com.example.other", path: "/Projects/y.ipa", autoRenew: true)
        let ids = RenewalEngine.supersededRecordIDs(records: [current, oldSamePath, oldAlreadyOff, otherPath],
                                                    keepingID: current.id,
                                                    originalIPAPath: "/Projects/x.ipa")
        XCTAssertEqual(ids, [oldSamePath.id])
    }

    // MARK: - 完全重复合并（迁移去重）

    func testDedupeCollapsesExactDuplicatesKeepingReferenced() {
        let first = project(fileName: "MangaDock.ipa", bundleID: "com.example.manga", importedAt: Date(timeIntervalSince1970: 100), relativePath: "Projects/a.ipa")
        let second = project(fileName: "MangaDock-1.ipa", bundleID: "com.example.manga", importedAt: Date(timeIntervalSince1970: 200), relativePath: "Projects/b.ipa")
        let third = project(fileName: "MangaDock-2.ipa", bundleID: "com.example.manga", importedAt: Date(timeIntervalSince1970: 300), relativePath: "Projects/c.ipa")
        let other = project(fileName: "B", bundleID: "com.example.b", importedAt: Date(timeIntervalSince1970: 150))

        // 已签记录引用第二份 → 保留第二份，占组内首次出现的位置
        let outcome = ProjectStore.deduplicatedProjects([first, other, second, third],
                                                        referencedPaths: [second.fileURL.path])
        XCTAssertEqual(outcome.kept.map(\.id), [second.id, other.id])
        XCTAssertEqual(Set(outcome.removed.map(\.id)), [first.id, third.id])
    }

    func testDedupeKeepsDifferentVersionsAndSizes() {
        var v1 = project(fileName: "A", bundleID: "com.example.a", importedAt: Date(timeIntervalSince1970: 100))
        var v2 = project(fileName: "A", bundleID: "com.example.a", importedAt: Date(timeIntervalSince1970: 200))
        v2.version = "2.0"
        var bigger = project(fileName: "A", bundleID: "com.example.a", importedAt: Date(timeIntervalSince1970: 300))
        bigger.size = 2048
        v1.size = 1024
        let outcome = ProjectStore.deduplicatedProjects([v1, v2, bigger], referencedPaths: [])
        XCTAssertEqual(outcome.kept.count, 3, "不同版本/大小是故意保留的多版本，不合并")
        XCTAssertTrue(outcome.removed.isEmpty)
    }

    func testDedupeInheritsRenameAndSettings() {
        let plain = project(fileName: "A", bundleID: "com.example.a", importedAt: Date(timeIntervalSince1970: 100), relativePath: "Projects/a.ipa")
        var customized = project(fileName: "A-1", bundleID: "com.example.a", importedAt: Date(timeIntervalSince1970: 200), relativePath: "Projects/b.ipa")
        customized.renamedTitle = "我的 A"
        var settings = ProjectSignSettings()
        settings.customBundleID = "com.example.a.custom"
        customized.signSettings = settings

        // 无引用时带自定义的那份优先保留
        let outcome = ProjectStore.deduplicatedProjects([plain, customized], referencedPaths: [])
        XCTAssertEqual(outcome.kept.map(\.id), [customized.id])
        XCTAssertEqual(outcome.kept.first?.renamedTitle, "我的 A")
        XCTAssertEqual(outcome.kept.first?.signSettings?.customBundleID, "com.example.a.custom")
        XCTAssertEqual(outcome.removed.map(\.id), [plain.id])
    }

    func testDedupeSkipsZeroSizeRecords() {
        var a = project(fileName: "A", bundleID: "com.example.a", importedAt: Date(timeIntervalSince1970: 100))
        var b = project(fileName: "A", bundleID: "com.example.a", importedAt: Date(timeIntervalSince1970: 200))
        a.size = 0
        b.size = 0
        let outcome = ProjectStore.deduplicatedProjects([a, b], referencedPaths: [])
        XCTAssertEqual(outcome.kept.count, 2, "大小未知的记录不参与合并")
    }
}
