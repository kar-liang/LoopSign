import XCTest
@testable import LoopSign

final class RenewalSchedulingTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    func testRefreshEarliestDueIsFifteenMinutes() {
        let past = now.addingTimeInterval(-3600)
        XCTAssertEqual(RenewalPolicy.refreshEarliest(now: now, nextRenewalDate: past),
                       now.addingTimeInterval(15 * 60))
        XCTAssertEqual(RenewalPolicy.refreshEarliest(now: now, nextRenewalDate: now),
                       now.addingTimeInterval(15 * 60))
    }

    func testRefreshEarliestAlignsUpcomingWindow() {
        let soon = now.addingTimeInterval(2 * 3600)
        XCTAssertEqual(RenewalPolicy.refreshEarliest(now: now, nextRenewalDate: soon), soon)
    }

    func testRefreshEarliestRoutineWithoutRecords() {
        XCTAssertEqual(RenewalPolicy.refreshEarliest(now: now, nextRenewalDate: nil),
                       now.addingTimeInterval(RenewalPolicy.checkInterval))
        let far = now.addingTimeInterval(3 * 86400)
        XCTAssertEqual(RenewalPolicy.refreshEarliest(now: now, nextRenewalDate: far),
                       now.addingTimeInterval(RenewalPolicy.checkInterval))
    }

    func testProcessingEarliestDueIsOneMinute() {
        let past = now.addingTimeInterval(-3600)
        XCTAssertEqual(RenewalPolicy.processingEarliest(now: now, nextRenewalDate: past),
                       now.addingTimeInterval(60))
        let soon = now.addingTimeInterval(2 * 3600)
        XCTAssertEqual(RenewalPolicy.processingEarliest(now: now, nextRenewalDate: soon), soon)
        XCTAssertEqual(RenewalPolicy.processingEarliest(now: now, nextRenewalDate: nil),
                       now.addingTimeInterval(RenewalPolicy.checkInterval))
    }
}
