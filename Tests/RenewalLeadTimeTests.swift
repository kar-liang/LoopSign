import XCTest
@testable import LoopSign

final class RenewalLeadTimeTests: XCTestCase {
    func testDefaultLeadIs36Hours() {
        XCTAssertEqual(RenewalPolicy.defaultLeadHours, 36)
        XCTAssertEqual(RenewalPolicy.leadTime, 36 * 3600)
        XCTAssertEqual(AppSettings().renewalLeadHours, 36)
    }

    func testLeadOptionsCoverOneToSixDays() {
        for days in 1...6 {
            XCTAssertTrue(RenewalPolicy.leadOptionsHours.contains(days * 24))
            XCTAssertEqual(RenewalPolicy.leadTime(hours: days * 24), TimeInterval(days) * 86400)
        }
    }

    func testInvalidLeadFallsBackToDefault() {
        XCTAssertEqual(RenewalPolicy.normalizedLeadHours(0), 36)
        XCTAssertEqual(RenewalPolicy.normalizedLeadHours(999), 36)
    }

    func testNextRenewalWindowUsesLeadHours() {
        let expiry = Date(timeIntervalSince1970: 1_800_000_000)
        var record = SignedAppRecord(name: "A", bundleID: "com.example.a",
                                     originalIPAPath: "", signedIPAPath: "",
                                     appleID: "", teamID: "", profileUUID: "",
                                     profileName: "", signedAt: expiry,
                                     profileExpiresAt: expiry)
        record.autoRenew = true
        XCTAssertEqual(record.nextRenewalAt(leadHours: 36), expiry.addingTimeInterval(-36 * 3600))
        XCTAssertEqual(record.nextRenewalAt(leadHours: 144), expiry.addingTimeInterval(-6 * 86400))
        XCTAssertEqual(record.nextRenewalAt, record.nextRenewalAt(leadHours: 36))
    }

    func testOldSettingsJSONWithoutLeadDecodesToDefault() throws {
        let json = #"{"autoRenewEnabled":true,"anisetteServerURL":""}"#.data(using: .utf8)!
        let decoded = try JSONDecoder().decode(AppSettings.self, from: json)
        XCTAssertEqual(decoded.renewalLeadHours, 36)
    }

    func testSettingsRoundTripKeepsLead() throws {
        var settings = AppSettings()
        settings.renewalLeadHours = 120
        let decoded = try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(settings))
        XCTAssertEqual(decoded.renewalLeadHours, 120)
    }
}
