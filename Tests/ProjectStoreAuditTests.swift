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

    func testResolveTeamIDExplicitSettingsTeamWins() {
        let team = RenewalEngine.resolveTeamID(settingsTeamID: "FIXED", settingsAppleID: "b@example.com",
                                               callerTeamID: "ATEAM", storedTeamID: "BTEAM",
                                               loadedTeamIDs: ["BTEAM"], selectedTeamID: "BTEAM")
        XCTAssertEqual(team, "FIXED")
    }

    func testResolveTeamIDFollowCurrentAccountUsesCallerTeam() {
        let team = RenewalEngine.resolveTeamID(settingsTeamID: "", settingsAppleID: "",
                                               callerTeamID: "ATEAM", storedTeamID: "ATEAM",
                                               loadedTeamIDs: ["ATEAM"], selectedTeamID: "ATEAM")
        XCTAssertEqual(team, "ATEAM")
    }

    func testResolveTeamIDFixedAccountUsesStoredTeamNotCallerTeam() {
        // 项目固定账号 B、当前账号 A：不能用 A 的团队（callerTeamID）串台
        let team = RenewalEngine.resolveTeamID(settingsTeamID: "", settingsAppleID: "b@example.com",
                                               callerTeamID: "ATEAM", storedTeamID: "BTEAM",
                                               loadedTeamIDs: ["BTEAM"], selectedTeamID: "BTEAM")
        XCTAssertEqual(team, "BTEAM")
    }

    func testResolveTeamIDFixedAccountStaleStoredFallsBackToSelected() {
        let team = RenewalEngine.resolveTeamID(settingsTeamID: "", settingsAppleID: "b@example.com",
                                               callerTeamID: "ATEAM", storedTeamID: "OLDTEAM",
                                               loadedTeamIDs: ["BTEAM"], selectedTeamID: "BTEAM")
        XCTAssertEqual(team, "BTEAM", "存的团队已失效时用该账号当前选中团队")
    }

    func testResolveTeamIDFixedAccountTrustsStoredWhenTeamsNotLoaded() {
        let team = RenewalEngine.resolveTeamID(settingsTeamID: "", settingsAppleID: "b@example.com",
                                               callerTeamID: "ATEAM", storedTeamID: "BTEAM",
                                               loadedTeamIDs: [], selectedTeamID: "")
        XCTAssertEqual(team, "BTEAM")
    }

    func testReusableRecordMatchesEffectiveAccount() {
        func record(appleID: String) -> SignedAppRecord {
            SignedAppRecord(name: "X", bundleID: "com.example.x", originalIPAPath: "/Projects/x.ipa",
                            signedIPAPath: "/signed/x.ipa", appleID: appleID,
                            teamID: "TEAM", profileUUID: "u", profileName: "p",
                            signedAt: Date(), profileExpiresAt: Date().addingTimeInterval(86400))
        }
        let byA = record(appleID: "a@example.com")
        let byB = record(appleID: "b@example.com")
        // 固定账号 B 签名时按生效账号 B 匹配，复用 B 的旧记录而不是新建
        XCTAssertEqual(RenewalEngine.reusableRecord(in: [byA, byB], bundleID: "com.example.x", appleID: "b@example.com")?.id, byB.id)
        XCTAssertNil(RenewalEngine.reusableRecord(in: [byA], bundleID: "com.example.x", appleID: "b@example.com"))
    }

    func testHealableRecordIDsOnlyMissingSameBundle() {
        func record(bundleID: String, path: String) -> SignedAppRecord {
            SignedAppRecord(name: "X", bundleID: bundleID, originalIPAPath: path,
                            signedIPAPath: "/signed/x.ipa", appleID: "a@example.com",
                            teamID: "TEAM", profileUUID: "u", profileName: "p",
                            signedAt: Date(), profileExpiresAt: Date().addingTimeInterval(86400))
        }
        let missing = record(bundleID: "com.example.x", path: "/Projects/deleted.ipa")
        let present = record(bundleID: "com.example.x", path: "/Projects/kept.ipa")
        let otherBundle = record(bundleID: "com.example.y", path: "/Projects/deleted.ipa")
        let ids = ProjectStore.healableRecordIDs(records: [missing, present, otherBundle],
                                                 bundleID: "com.example.x") { $0 == "/Projects/kept.ipa" }
        XCTAssertEqual(ids, [missing.id])
    }

    func testNeedsIconBackfillNegativeCache() {
        var p = project(fileName: "A", bundleID: "com.example.a", importedAt: Date(timeIntervalSince1970: 100))
        XCTAssertTrue(ProjectStore.needsIconBackfill(p), "没图标也没尝试过 → 需要补提取")
        p.iconAttemptedAt = Date(timeIntervalSince1970: 200)
        XCTAssertFalse(ProjectStore.needsIconBackfill(p), "已尝试仍无图标 → 负缓存跳过")
        p.iconAttemptedAt = nil
        p.iconRelativePath = "Projects/Icons/x.png"
        XCTAssertFalse(ProjectStore.needsIconBackfill(p), "已有图标 → 不需要")
    }

    func testUpsertReimportResetsIconAttempt() {
        var original = project(fileName: "A", bundleID: "com.example.a", importedAt: Date(timeIntervalSince1970: 100))
        original.iconAttemptedAt = Date(timeIntervalSince1970: 100)
        var reimported = project(fileName: "A", bundleID: "com.example.a", importedAt: Date(timeIntervalSince1970: 999))
        reimported.iconAttemptedAt = Date(timeIntervalSince1970: 999)
        reimported.iconRelativePath = "Projects/Icons/new.png"
        let outcome = ProjectStore.upsertedProjects([original], inserting: reimported)
        XCTAssertEqual(outcome.projects.first?.iconAttemptedAt, Date(timeIntervalSince1970: 999), "重导入刷新尝试标记")
        XCTAssertEqual(outcome.projects.first?.iconRelativePath, "Projects/Icons/new.png")
    }

    func testDecodeLegacyProjectsWithoutIconAttemptedAt() throws {
        // 旧版 projects.json 没有 iconAttemptedAt 键，必须能解码（nil）
        let json = """
        [{"id":"11111111-1111-1111-1111-111111111111","fileName":"A.ipa","relativePath":"Projects/a.ipa",
          "appName":"A","bundleID":"com.example.a","version":"1.0","buildNumber":"1","minimumOS":"17.0",
          "size":1024,"pluginCount":0,"hasWatchApp":false,"source":"file","importedAt":"2026-12-19T00:00:00Z"}]
        """
        let decoded = try XCTUnwrap(ProjectStore.decodeProjects(Data(json.utf8)))
        XCTAssertEqual(decoded.count, 1)
        XCTAssertNil(decoded.first?.iconAttemptedAt)
        XCTAssertTrue(ProjectStore.needsIconBackfill(try XCTUnwrap(decoded.first)), "旧项目无标记 → 补提取一次后写负缓存")
    }

    func testCellularSkipEventDedupe() {
        let now = Date(timeIntervalSince1970: 100_000)
        XCTAssertTrue(RenewalEngine.shouldAppendCellularSkipEvent(lastEvent: nil, now: now))
        var recent = RenewalEvent(appName: "自动续签", message: RenewalEngine.cellularSkipMessage, success: false)
        recent.date = now.addingTimeInterval(-3600)
        XCTAssertFalse(RenewalEngine.shouldAppendCellularSkipEvent(lastEvent: recent, now: now), "6 小时内同文案不重复写")
        var old = recent
        old.date = now.addingTimeInterval(-7 * 3600)
        XCTAssertTrue(RenewalEngine.shouldAppendCellularSkipEvent(lastEvent: old, now: now))
        var other = recent
        other.message = "续签成功"
        XCTAssertTrue(RenewalEngine.shouldAppendCellularSkipEvent(lastEvent: other, now: now))
    }
}
