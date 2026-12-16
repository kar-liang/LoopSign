import XCTest
import CryptoKit
@testable import LoopSign

/// anisette v3 本机状态派生对拍：md_lu = SHA256(identifier) hex，
/// device_id = identifier 按 UUID 字节序格式化（与 isideload 一致）。
final class AnisetteStateTests: XCTestCase {

    func testDerivedIdentifiers() {
        let identifier = Data((0..<16).map { UInt8($0) })
        let state = AnisetteV3State(identifier: identifier, adiPB: nil)

        XCTAssertEqual(state.deviceID, "00010203-0405-0607-0809-0a0b0c0d0e0f")

        let expectedLU = SHA256.hash(data: identifier).map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(state.mdLUHex, expectedLU)
        XCTAssertEqual(state.mdLUHex.count, 64)
        XCTAssertFalse(state.isProvisioned)
    }

    func testFreshStateHasSixteenByteIdentifier() {
        let state = AnisetteV3State.fresh()
        XCTAssertEqual(state.identifier.count, 16)
        XCTAssertNil(state.adiPB)
    }

    func testClientInfoKind() {
        XCTAssertEqual(AnisetteClientInfo(clientInfo: "<Windows;10.0> <com.apple.AuthKit/1>", userAgent: "").kind, "windows")
        XCTAssertEqual(AnisetteClientInfo(clientInfo: "<Mac15,7> <macOS;27.0> <com.apple.AuthKit/1>", userAgent: "").kind, "macos")
        XCTAssertFalse(AnisetteClientInfo(clientInfo: "<Mac15,7> <macOS;27.0>", userAgent: "").isUsableForRemoteLogin)
        XCTAssertTrue(AnisetteClientInfo(clientInfo: "<Windows;10.0>", userAgent: "").isUsableForRemoteLogin)
    }

    func testServerNormalization() {
        XCTAssertEqual(AnisetteVault.normalizedServer("ani.sidestore.io"), "https://win.ani.sidestore.io")
        XCTAssertEqual(AnisetteVault.normalizedServer("http://ani.example.com/"), "https://ani.example.com")
        XCTAssertEqual(AnisetteVault.normalizedServer("https://ani.jkcoxson.com"), "https://ani.jkcoxson.com")
    }

    func testLogRedaction() {
        let redacted = AppLog.redact("login yuan.test@icloud.com password=abc123 token: xyz")
        XCTAssertFalse(redacted.contains("yuan.test@icloud.com"))
        XCTAssertFalse(redacted.contains("abc123"))
        XCTAssertTrue(redacted.contains("y***@icloud.com"))
    }
}
