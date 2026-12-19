import XCTest
@testable import LoopSign

/// 0.1.27 首装前审计（2026-12-18）：描述文件证书包含校验与 machineId 稳定性。
final class ProfileCertCheckTests: XCTestCase {

    private func makeProfileData(applicationIdentifier: String,
                                 certificates: [Data],
                                 expired: Bool = false) -> Data {
        let plist: [String: Any] = [
            "Name": "Test Profile",
            "UUID": "00000000-0000-0000-0000-000000000001",
            "TeamIdentifier": ["TEAM123456"],
            "ExpirationDate": Date().addingTimeInterval(expired ? -3600 : 7 * 86400),
            "ProvisionedDevices": ["00008140-001C5CC23668801C"],
            "DeveloperCertificates": certificates,
            "Entitlements": [
                "application-identifier": applicationIdentifier,
                "get-task-allow": true
            ]
        ]
        let xml = try! PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        // 模拟 CMS 包裹：plist 前后加任意字节，parse 只截取 xml 段。
        return Data([0x30, 0x82]) + xml + Data([0x00, 0x01])
    }

    func testParseExtractsDeveloperCertificates() throws {
        let cert = Data([0x01, 0x02, 0x03])
        let profile = try ProvisioningProfile.parse(
            makeProfileData(applicationIdentifier: "TEAM123456.com.karliang.mangadock", certificates: [cert]))
        XCTAssertEqual(profile.developerCertificates, [cert])
        XCTAssertTrue(profile.containsCertificate(der: cert))
        XCTAssertFalse(profile.containsCertificate(der: Data([0x09])))
    }

    func testCoversExplicitBundleID() throws {
        let profile = try ProvisioningProfile.parse(
            makeProfileData(applicationIdentifier: "TEAM123456.com.karliang.mangadock", certificates: []))
        XCTAssertTrue(profile.covers(bundleID: "com.karliang.mangadock"))
        XCTAssertFalse(profile.covers(bundleID: "com.karliang.xmgo"))
    }

    func testProfileProblemDetectsMissingCertificate() throws {
        let cert = Data([0xAA, 0xBB])
        let profile = try ProvisioningProfile.parse(
            makeProfileData(applicationIdentifier: "TEAM123456.com.karliang.mangadock", certificates: []))
        XCTAssertEqual(
            RenewalEngine.profileProblem(profile, bundleID: "com.karliang.mangadock", certificateDER: cert),
            "描述文件未包含签名证书")
    }

    func testProfileProblemNilWhenComplete() throws {
        let cert = Data([0xAA, 0xBB])
        let profile = try ProvisioningProfile.parse(
            makeProfileData(applicationIdentifier: "TEAM123456.com.karliang.mangadock", certificates: [cert]))
        XCTAssertNil(RenewalEngine.profileProblem(profile, bundleID: "com.karliang.mangadock", certificateDER: cert))
    }

    func testProfileProblemDetectsExpiryAndCoverage() throws {
        let expired = try ProvisioningProfile.parse(
            makeProfileData(applicationIdentifier: "TEAM123456.com.karliang.mangadock", certificates: [], expired: true))
        XCTAssertEqual(
            RenewalEngine.profileProblem(expired, bundleID: "com.karliang.mangadock", certificateDER: nil),
            "下载到的描述文件已过期")

        let other = try ProvisioningProfile.parse(
            makeProfileData(applicationIdentifier: "TEAM123456.com.other.app", certificates: []))
        XCTAssertEqual(
            RenewalEngine.profileProblem(other, bundleID: "com.karliang.mangadock", certificateDER: nil),
            "描述文件不覆盖 com.karliang.mangadock")
    }

    func testDERFromPEM() {
        let der = Data([0x30, 0x03, 0x02, 0x01, 0x05])
        let pem = "-----BEGIN CERTIFICATE-----\n\(der.base64EncodedString())\n-----END CERTIFICATE-----\n"
        XCTAssertEqual(RenewalEngine.der(fromPEM: pem), der)
    }

    func testStableMachineIDIsDeterministic() {
        let first = SigningIdentityService.stableMachineID(appleID: "Spare@Example.com", teamID: "TEAM123456")
        let second = SigningIdentityService.stableMachineID(appleID: "spare@example.com", teamID: "TEAM123456")
        XCTAssertEqual(first, second)
        XCTAssertNotNil(UUID(uuidString: first))
        XCTAssertNotEqual(first, SigningIdentityService.stableMachineID(appleID: "spare@example.com", teamID: "OTHERTEAM1"))
    }
}
