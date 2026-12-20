import XCTest
@testable import LoopSign

/// 登录熔断规则对拍：拒绝 2 次暂停 15 分钟、锁号立即暂停 1 小时、繁忙暂停 10 分钟、
/// 静默 2FA 暂停只挡静默不挡手动、成功清零、暂停到期后下一次拒绝立即再暂停。
final class LoginGuardTests: XCTestCase {

    func testTwoFactorRouting() {
        XCTAssertEqual(GrandSlamClient.twoFactorRoute(au: "trustedDeviceSecondaryAuth", hsc: 0), .device)
        XCTAssertEqual(GrandSlamClient.twoFactorRoute(au: "secondaryAuth", hsc: 0), .sms)
        XCTAssertEqual(GrandSlamClient.twoFactorRoute(au: "repair", hsc: 0), .none)
        XCTAssertEqual(GrandSlamClient.twoFactorRoute(au: nil, hsc: 409), .alreadySent)
        XCTAssertEqual(GrandSlamClient.twoFactorRoute(au: nil, hsc: 200), .none)
        XCTAssertEqual(GrandSlamClient.twoFactorRoute(au: "", hsc: 0), .none)
        XCTAssertEqual(GrandSlamClient.twoFactorRoute(au: "somethingNew", hsc: 0), .device)
    }
    private let t0 = Date(timeIntervalSince1970: 1_700_000_000)

    func testTwoRejectionsPauseFifteenMinutes() {
        var guardState = LoginGuard()
        guardState.recordFailure(.rejection, now: t0)
        XCTAssertTrue(guardState.canAttempt(manual: true, now: t0))
        guardState.recordFailure(.rejection, now: t0)
        XCTAssertFalse(guardState.canAttempt(manual: true, now: t0.addingTimeInterval(60)))
        XCTAssertFalse(guardState.canAttempt(manual: false, now: t0.addingTimeInterval(60)))
        XCTAssertTrue(guardState.canAttempt(manual: true, now: t0.addingTimeInterval(15 * 60 + 1)))
    }

    func testLockedPausesImmediately() {
        var guardState = LoginGuard()
        guardState.recordFailure(.locked, now: t0)
        XCTAssertFalse(guardState.canAttempt(manual: true, now: t0.addingTimeInterval(60)))
        XCTAssertTrue(guardState.canAttempt(manual: true, now: t0.addingTimeInterval(60 * 60 + 1)))
    }

    func testBusyPausesTenMinutes() {
        var guardState = LoginGuard()
        guardState.recordFailure(.busy, now: t0)
        XCTAssertFalse(guardState.canAttempt(manual: false, now: t0.addingTimeInterval(60)))
        XCTAssertTrue(guardState.canAttempt(manual: false, now: t0.addingTimeInterval(10 * 60 + 1)))
    }

    func testNeedsInteractiveBlocksSilentOnly() {
        var guardState = LoginGuard()
        guardState.recordFailure(.needsInteractive, now: t0)
        XCTAssertFalse(guardState.canAttempt(manual: false, now: t0.addingTimeInterval(60)))
        XCTAssertTrue(guardState.canAttempt(manual: true, now: t0.addingTimeInterval(60)))
    }

    func testSuccessResets() {
        var guardState = LoginGuard()
        guardState.recordFailure(.rejection, now: t0)
        guardState.recordFailure(.rejection, now: t0)
        guardState.recordSuccess()
        XCTAssertTrue(guardState.canAttempt(manual: true, now: t0))
        guardState.recordFailure(.rejection, now: t0)
        XCTAssertTrue(guardState.canAttempt(manual: true, now: t0))
    }

    func testRejectionAfterPauseExpiryRepausesImmediately() {
        var guardState = LoginGuard()
        guardState.recordFailure(.rejection, now: t0)
        guardState.recordFailure(.rejection, now: t0)
        let after = t0.addingTimeInterval(16 * 60)
        guardState.pruneExpiredPause(now: after)
        XCTAssertTrue(guardState.canAttempt(manual: true, now: after))
        guardState.recordFailure(.rejection, now: after)
        XCTAssertFalse(guardState.canAttempt(manual: true, now: after.addingTimeInterval(60)))
    }

    func testClassify() {
        XCTAssertEqual(AuthFailureKind.classify(AppleAuthError.invalidCredentials), .rejection)
        XCTAssertEqual(AuthFailureKind.classify(AppleAuthError.server(code: -22406, message: "x")), .rejection)
        XCTAssertEqual(AuthFailureKind.classify(AppleAuthError.server(code: -20209, message: "Your account is locked")), .locked)
        XCTAssertEqual(AuthFailureKind.classify(AppleAuthError.network("HTTP 503")), .busy)
        XCTAssertEqual(AuthFailureKind.classify(AppleAuthError.network("timed out")), .other)
    }

    // MARK: - 按账号隔离（LoginGuardStore）

    func testStoreIsolatesAccounts() {
        var store = LoginGuardStore()
        store.recordFailure(for: "a@example.com", .rejection, now: t0)
        store.recordFailure(for: "a@example.com", .rejection, now: t0)
        // A 进入暂停，B 不受连带
        XCTAssertFalse(store.canAttempt(for: "a@example.com", manual: true, now: t0.addingTimeInterval(60)))
        XCTAssertTrue(store.canAttempt(for: "b@example.com", manual: true, now: t0.addingTimeInterval(60)))
        XCTAssertTrue(store.canAttempt(for: "b@example.com", manual: false, now: t0.addingTimeInterval(60)))
        // B 的成功不清掉 A 的暂停
        store.recordSuccess(for: "b@example.com")
        XCTAssertFalse(store.canAttempt(for: "a@example.com", manual: true, now: t0.addingTimeInterval(60)))
        // A 成功后恢复
        store.recordSuccess(for: "a@example.com")
        XCTAssertTrue(store.canAttempt(for: "a@example.com", manual: true, now: t0.addingTimeInterval(60)))
    }

    func testStoreNeedsInteractiveManualExceptionPerAccount() {
        var store = LoginGuardStore()
        store.recordFailure(for: "a@example.com", .needsInteractive, now: t0)
        // 手动例外只对该账号生效：A 手动可试、静默不可；B 静默也可试
        XCTAssertTrue(store.canAttempt(for: "a@example.com", manual: true, now: t0.addingTimeInterval(60)))
        XCTAssertFalse(store.canAttempt(for: "a@example.com", manual: false, now: t0.addingTimeInterval(60)))
        XCTAssertTrue(store.canAttempt(for: "b@example.com", manual: false, now: t0.addingTimeInterval(60)))
    }

    func testStoreRoundtrip() throws {
        var store = LoginGuardStore()
        store.recordFailure(for: "a@example.com", .locked, now: t0)
        store.recordFailure(for: "b@example.com", .rejection, now: t0)
        let data = try JSONEncoder().encode(store)
        let decoded = try JSONDecoder().decode(LoginGuardStore.self, from: data)
        XCTAssertEqual(decoded, store)
        XCTAssertFalse(decoded.canAttempt(for: "a@example.com", manual: true, now: t0.addingTimeInterval(60)))
        XCTAssertTrue(decoded.canAttempt(for: "b@example.com", manual: true, now: t0.addingTimeInterval(60)))
    }

    func testStoreSeedDoesNotOverwrite() {
        var store = LoginGuardStore()
        var existing = LoginGuard()
        existing.recordFailure(.locked, now: t0)
        store.seed(existing, for: "a@example.com")
        store.seed(LoginGuard(), for: "a@example.com")
        XCTAssertFalse(store.canAttempt(for: "a@example.com", manual: true, now: t0.addingTimeInterval(60)))
    }
}
