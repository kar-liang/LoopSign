import XCTest
@testable import LoopSign

/// 「已签名」标记匹配：同 Bundle ID 多版本项目只标记对应版本卡。
final class SignedRecordMatcherTests: XCTestCase {
    private func project(fileName: String, bundleID: String, version: String,
                         relativePath: String) -> ProjectRecord {
        ProjectRecord(fileName: fileName,
                      relativePath: relativePath,
                      appName: fileName,
                      bundleID: bundleID,
                      version: version,
                      buildNumber: "1",
                      minimumOS: "17.0",
                      size: 1024,
                      source: .file)
    }

    private func record(bundleID: String, version: String, originalIPAPath: String) -> SignedAppRecord {
        SignedAppRecord(name: "X",
                        bundleID: bundleID,
                        version: version,
                        originalIPAPath: originalIPAPath,
                        signedIPAPath: "/tmp/signed.ipa",
                        appleID: "a@example.com",
                        teamID: "TEAM",
                        profileUUID: "uuid",
                        profileName: "profile",
                        signedAt: Date(timeIntervalSince1970: 1000),
                        profileExpiresAt: Date(timeIntervalSince1970: 2000))
    }

    /// 双同 ID 不同版本：路径对不上时按版本号只标记对应版本卡。
    func testSameBundleIDMatchesByVersionOnly() {
        let bundleID = "com.example.manga"
        let new = project(fileName: "MangaDock-3.39.ipa", bundleID: bundleID,
                          version: "3.39", relativePath: "Projects/new.ipa")
        let old = project(fileName: "MangaDock-3.38.ipa", bundleID: bundleID,
                          version: "3.38", relativePath: "Projects/old.ipa")
        // 记录路径是旧容器绝对路径、文件名也对不上项目文件名，只剩版本号可匹配；
        // 记录版本号带 v 前缀，验证归一化。
        let signed = record(bundleID: bundleID, version: "v3.39",
                            originalIPAPath: "/var/mobile/Containers/Data/Application/OLD-UUID/Documents/Imports/MangaDock.ipa")

        let projects = [new, old]
        XCTAssertEqual(SignedRecordMatcher.record(for: new, in: [signed], allProjects: projects)?.id, signed.id)
        XCTAssertNil(SignedRecordMatcher.record(for: old, in: [signed], allProjects: projects))
    }

    /// 路径规范化命中：容器 UUID 变了、/private 前缀与尾随斜杠不同，
    /// 相对路径后缀一致仍应命中，且优先于版本号。
    func testPathNormalizationMatchesAcrossContainerChange() {
        let bundleID = "com.example.manga"
        let new = project(fileName: "MangaDock-3.39.ipa", bundleID: bundleID,
                          version: "3.39", relativePath: "Projects/new.ipa")
        let old = project(fileName: "MangaDock-3.38.ipa", bundleID: bundleID,
                          version: "3.38", relativePath: "Projects/old.ipa")
        let signed = record(bundleID: bundleID, version: "3.38",
                            originalIPAPath: "/private/var/mobile/Containers/Data/Application/OLD-UUID/Library/Application Support/Projects/new.ipa/")

        let projects = [new, old]
        XCTAssertEqual(SignedRecordMatcher.record(for: new, in: [signed], allProjects: projects)?.id, signed.id)
    }

    /// Bundle ID + 文件名：版本号对不上时按文件名匹配对应卡。
    func testSameBundleIDMatchesByFileName() {
        let bundleID = "com.example.manga"
        let new = project(fileName: "MangaDock-3.39.ipa", bundleID: bundleID,
                          version: "3.39", relativePath: "Projects/new.ipa")
        let old = project(fileName: "MangaDock-3.38.ipa", bundleID: bundleID,
                          version: "3.38", relativePath: "Projects/old.ipa")
        let signed = record(bundleID: bundleID, version: "",
                            originalIPAPath: "/tmp/imports/MangaDock-3.39.ipa")

        let projects = [new, old]
        XCTAssertEqual(SignedRecordMatcher.record(for: new, in: [signed], allProjects: projects)?.id, signed.id)
        XCTAssertNil(SignedRecordMatcher.record(for: old, in: [signed], allProjects: projects))
    }

    /// 单项目 Bundle ID 兜底仍生效：路径、版本、文件名都对不上也标记。
    func testSingleProjectBundleIDFallback() {
        let only = project(fileName: "Solo.ipa", bundleID: "com.example.solo",
                           version: "1.0", relativePath: "Projects/solo.ipa")
        let signed = record(bundleID: "com.example.solo", version: "0.9",
                            originalIPAPath: "/tmp/elsewhere/other.ipa")

        XCTAssertEqual(SignedRecordMatcher.record(for: only, in: [signed], allProjects: [only])?.id, signed.id)
    }

    /// 同名文件不同版本不误标：各版本都叫 MangaDock.ipa 时，
    /// 新导入未签名的 v3.40 不能挂上 v3.39 的已签名标记（2026-12-24 真机）。
    func testSameFileNameDifferentVersionDoesNotMark() {
        let bundleID = "com.example.manga"
        let v340 = project(fileName: "MangaDock.ipa", bundleID: bundleID,
                           version: "3.40", relativePath: "Projects/v340.ipa")
        let v339 = project(fileName: "MangaDock.ipa", bundleID: bundleID,
                           version: "3.39", relativePath: "Projects/v339.ipa")
        let v338 = project(fileName: "MangaDock.ipa", bundleID: bundleID,
                           version: "3.38", relativePath: "Projects/v338.ipa")
        let signed = record(bundleID: bundleID, version: "3.39",
                            originalIPAPath: "/tmp/imports/MangaDock.ipa")

        let projects = [v340, v339, v338]
        XCTAssertNil(SignedRecordMatcher.record(for: v340, in: [signed], allProjects: projects))
        XCTAssertEqual(SignedRecordMatcher.record(for: v339, in: [signed], allProjects: projects)?.id, signed.id)
        XCTAssertNil(SignedRecordMatcher.record(for: v338, in: [signed], allProjects: projects))
    }

    /// 无匹配不误标：同 ID 多项目、记录版本与文件名都对不上时两张卡都不标记。
    func testNoMatchDoesNotMarkAnyCard() {
        let bundleID = "com.example.manga"
        let new = project(fileName: "MangaDock-3.39.ipa", bundleID: bundleID,
                          version: "3.39", relativePath: "Projects/new.ipa")
        let old = project(fileName: "MangaDock-3.38.ipa", bundleID: bundleID,
                          version: "3.38", relativePath: "Projects/old.ipa")
        let signed = record(bundleID: bundleID, version: "3.37",
                            originalIPAPath: "/tmp/imports/MangaDock-3.37.ipa")

        let projects = [new, old]
        XCTAssertNil(SignedRecordMatcher.record(for: new, in: [signed], allProjects: projects))
        XCTAssertNil(SignedRecordMatcher.record(for: old, in: [signed], allProjects: projects))
    }
}
