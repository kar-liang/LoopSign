import XCTest
@testable import LoopSign

/// 2026-12-20 后台续签就绪审计：系统取消不记为续签失败的判定回归测试。
final class RenewalCancellationTests: XCTestCase {
    func testTaskCancellationIsCancellation() {
        XCTAssertTrue(RenewalEngine.isCancellation(CancellationError()))
    }

    func testURLCancelledIsCancellation() {
        XCTAssertTrue(RenewalEngine.isCancellation(URLError(.cancelled)))
    }

    func testURLTimeoutIsNotCancellation() {
        XCTAssertFalse(RenewalEngine.isCancellation(URLError(.timedOut)))
    }

    func testGenericErrorIsNotCancellation() {
        XCTAssertFalse(RenewalEngine.isCancellation(NSError(domain: "test", code: 1)))
    }
}
