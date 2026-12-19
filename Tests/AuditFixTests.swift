import XCTest
@testable import LoopSign

/// 2026-12-18 真机前审计 4 项小修的回归测试（可单测的两项）。
final class AuditFixTests: XCTestCase {
    func testTLSErrorIsTransport() {
        XCTAssertTrue(IdeviceInstaller.isTransportError(TLSPSK.TLSError.handshakeTimeout("test")))
    }

    func testEnvelopeErrorIsTransport() {
        XCTAssertTrue(IdeviceInstaller.isTransportError(RPPairingEnvelope.EnvelopeError.badMagic))
    }

    func testInstallErrorTextCombinesCodeAndDetail() {
        let text = InstallationProxyClient.installErrorText([
            "Error": "PackageExtractionFailed",
            "ErrorDescription": "无法解压安装包",
        ])
        XCTAssertEqual(text, "PackageExtractionFailed：无法解压安装包")
    }

    func testInstallErrorTextCodeOnly() {
        XCTAssertEqual(InstallationProxyClient.installErrorText(["Error": "ApplicationVerificationFailed"]),
                       "ApplicationVerificationFailed")
    }

    func testInstallErrorTextNone() {
        XCTAssertNil(InstallationProxyClient.installErrorText(["Status": "Complete"]))
    }
}
