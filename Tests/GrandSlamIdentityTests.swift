import XCTest
@testable import LoopSign

/// -20970 身份声明与序列号修复：init/complete 带身份头与 cpd capp/cbid，
/// apptokens 不带自有名字；序列号统一 C02000000000，旧缓存 "0" 归一。
final class GrandSlamIdentityTests: XCTestCase {
    private func headers(serial: String) -> AnisetteHeaders {
        AnisetteHeaders(machineID: "m", oneTimePassword: "otp", routingInfo: "0",
                        localUserID: "lu", deviceUniqueIdentifier: "dev",
                        serialNumber: serial, clientInfo: nil, userAgent: nil,
                        capturedAt: Date(), source: "test")
    }

    func testIdentityHeadersOnlyWhenIncluded() {
        let info = AnisetteClientInfo(clientInfo: "<Mac15,7> <Mac OS X;27.0;26A5378j> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
                                      userAgent: "akd/1.0 CFNetwork/808.1.4")
        var withIdentity = URLRequest(url: URL(string: "https://gsa.apple.com")!)
        GrandSlamTransport.applyBaseHeaders(to: &withIdentity, clientInfo: info, includeAppIdentity: true)
        XCTAssertEqual(withIdentity.value(forHTTPHeaderField: "X-Apple-Client-App-Name"), "LoopSign")
        XCTAssertEqual(withIdentity.value(forHTTPHeaderField: "X-Apple-I-Client-Bundle-Id"), "com.loopsign.app")

        var without = URLRequest(url: URL(string: "https://gsa.apple.com")!)
        GrandSlamTransport.applyBaseHeaders(to: &without, clientInfo: info)
        XCTAssertNil(without.value(forHTTPHeaderField: "X-Apple-Client-App-Name"))
        XCTAssertNil(without.value(forHTTPHeaderField: "X-Apple-I-Client-Bundle-Id"))
    }

    func testCPDIdentityAndSerial() {
        let cpd = GrandSlamClient.cpd(anisette: headers(serial: "0"), includeAppIdentity: true)
        XCTAssertEqual(cpd["capp"] as? String, "LoopSign")
        XCTAssertEqual(cpd["cbid"] as? String, "com.loopsign.app")
        XCTAssertEqual(cpd["X-Apple-I-SRL-NO"] as? String, "C02000000000")

        let tokenCPD = GrandSlamClient.cpd(anisette: headers(serial: "0"))
        XCTAssertNil(tokenCPD["capp"])
        XCTAssertNil(tokenCPD["cbid"])
        XCTAssertEqual(tokenCPD["X-Apple-I-SRL-NO"] as? String, "C02000000000")
    }

    func testSerialNormalization() {
        XCTAssertEqual(headers(serial: "0").effectiveSerialNumber, "C02000000000")
        XCTAssertEqual(headers(serial: "").effectiveSerialNumber, "C02000000000")
        XCTAssertEqual(headers(serial: "C02ABC123456").effectiveSerialNumber, "C02ABC123456")
        XCTAssertEqual(AnisetteSerial.value, "C02000000000")
    }
}

/// 检查更新版本比较与 Release 解析。
final class UpdateCheckerTests: XCTestCase {
    func testVersionCompare() {
        XCTAssertTrue(UpdateChecker.isNewer("v0.4.6", than: "0.4.5"))
        XCTAssertTrue(UpdateChecker.isNewer("0.5.0", than: "0.4.9"))
        XCTAssertFalse(UpdateChecker.isNewer("v0.4.5", than: "0.4.5"))
        XCTAssertFalse(UpdateChecker.isNewer("0.4.4", than: "0.4.5"))
        XCTAssertTrue(UpdateChecker.isNewer("1.0", than: "0.9.9"))
    }

    func testParseReleaseAndOutcome() throws {
        let json = """
        {"tag_name":"v0.4.6","name":"LoopSign 0.4.6","html_url":"https://github.com/kar-liang/LoopSign/releases/tag/v0.4.6","body":"notes"}
        """
        let release = try UpdateChecker.parseRelease(Data(json.utf8))
        XCTAssertEqual(release.tagName, "v0.4.6")
        guard case .updateAvailable = UpdateChecker.outcome(current: "0.4.5", release: release) else {
            return XCTFail("应判定有新版")
        }
        guard case .upToDate = UpdateChecker.outcome(current: "0.4.6", release: release) else {
            return XCTFail("应判定已是最新")
        }
    }

    func testParseReleaseRejectsBadJSON() {
        XCTAssertThrowsError(try UpdateChecker.parseRelease(Data("{}".utf8)))
    }
}
