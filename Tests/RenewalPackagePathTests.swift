import XCTest
@testable import LoopSign

final class RenewalPackagePathTests: XCTestCase {
    private let oldRoot = "/private/var/mobile/Containers/Shared/AppGroup/OLD-UUID"
    private let newRoot = "/private/var/mobile/Containers/Shared/AppGroup/NEW-UUID"

    func testCandidatesRebaseProjectsSuffixToCurrentContainer() {
        let stored = oldRoot + "/Projects/abc.ipa"
        let candidates = RenewalEngine.packageCandidates(storedPath: stored, rootPath: newRoot)
        XCTAssertEqual(candidates.first, stored)
        XCTAssertTrue(candidates.contains(newRoot + "/Projects/abc.ipa"))
    }

    func testResolveFindsPackageAfterContainerUUIDChange() {
        let stored = oldRoot + "/Projects/abc.ipa"
        let resolved = RenewalEngine.resolvePackage(storedPath: stored, rootPath: newRoot) {
            $0 == newRoot + "/Projects/abc.ipa"
        }
        XCTAssertEqual(resolved, newRoot + "/Projects/abc.ipa")
    }

    func testResolveFallsBackToFileNameInLibraryDirectories() {
        let stored = "/somewhere/else/xmgo.ipa"
        let resolved = RenewalEngine.resolvePackage(storedPath: stored, rootPath: newRoot) {
            $0 == newRoot + "/Signed/xmgo.ipa"
        }
        XCTAssertEqual(resolved, newRoot + "/Signed/xmgo.ipa")
    }

    func testResolvePrefersStoredPathWhenItExists() {
        let stored = oldRoot + "/Signed/app.ipa"
        let resolved = RenewalEngine.resolvePackage(storedPath: stored, rootPath: newRoot) { _ in true }
        XCTAssertEqual(resolved, stored)
    }

    func testResolveReturnsNilWhenNothingExists() {
        let resolved = RenewalEngine.resolvePackage(
            storedPath: oldRoot + "/Projects/gone.ipa", rootPath: newRoot) { _ in false }
        XCTAssertNil(resolved)
    }

    func testRelativeStoredPathResolvesAgainstRoot() {
        let resolved = RenewalEngine.resolvePackage(
            storedPath: "Projects/rel.ipa", rootPath: newRoot) {
            $0 == newRoot + "/Projects/rel.ipa"
        }
        XCTAssertEqual(resolved, newRoot + "/Projects/rel.ipa")
    }

    func testEmptyStoredPathHasNoCandidates() {
        XCTAssertTrue(RenewalEngine.packageCandidates(storedPath: "", rootPath: newRoot).isEmpty)
    }
}
