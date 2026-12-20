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

    func testClientInfoDecodesServerJSON() throws {
        // jkcoxson / SideStore v3 服务器的真实响应形状（snake_case 键名）。
        let json = #"{"client_info":"<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>","user_agent":"akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0"}"#
        let info = try JSONDecoder().decode(AnisetteClientInfo.self, from: Data(json.utf8))
        XCTAssertEqual(info.kind, "macos")
        XCTAssertTrue(info.isUsableForRemoteLogin)
        XCTAssertFalse(info.userAgent.isEmpty)
    }

    func testClientInfoKind() {
        XCTAssertEqual(AnisetteClientInfo(clientInfo: "<Windows;10.0> <com.apple.AuthKit/1>", userAgent: "").kind, "windows")
        XCTAssertEqual(AnisetteClientInfo(clientInfo: "<Mac15,7> <macOS;27.0> <com.apple.AuthKit/1>", userAgent: "").kind, "macos")
        // v3 本机独立配给不按 ADI 类型拒绝（主流 v3 服务器 client_info 即 macOS ADI）；
        // 类型只用于日志，GSA 真拒绝时由登录熔断兜底。
        XCTAssertTrue(AnisetteClientInfo(clientInfo: "<Mac15,7> <macOS;27.0>", userAgent: "").isUsableForRemoteLogin)
        XCTAssertTrue(AnisetteClientInfo(clientInfo: "<Windows;10.0>", userAgent: "").isUsableForRemoteLogin)
        XCTAssertFalse(AnisetteClientInfo(clientInfo: "", userAgent: "").isUsableForRemoteLogin)
    }

    func testClientInfoNormalizedForApple() {
        // mac-ani.jkcoxson.com 的真实 client_info（2026-12-20 实测）：GSA 对 <macOS;…> 拼写回 503，
        // 发给 Apple 前必须归一成 <Mac OS X;…>，机型/版本/构建号不动。
        let macAni = AnisetteClientInfo(clientInfo: "<Mac15,7> <macOS;27.0;26A5378j> <com.apple.AuthKit/1 (com.apple.akd/1.0)>", userAgent: "akd/1.0 CFNetwork/808.1.4")
        XCTAssertEqual(macAni.normalizedForApple, "<Mac15,7> <Mac OS X;27.0;26A5378j> <com.apple.AuthKit/1 (com.apple.akd/1.0)>")
        // 已是 Mac OS X 拼写（new.ani.sidestore.io / ani3）原样通过。
        let sideStore = "<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
        XCTAssertEqual(AnisetteClientInfo.normalizedForApple(sideStore), sideStore)
        // 非 macOS 的 client-info 不受影响。
        XCTAssertEqual(AnisetteClientInfo.normalizedForApple("<Windows;10.0> <com.apple.AuthKit/1>"), "<Windows;10.0> <com.apple.AuthKit/1>")
    }

    func testServerNormalization() {
        XCTAssertEqual(AnisetteVault.normalizedServer("ani.sidestore.io"), "https://ani.sidestore.io")
        XCTAssertEqual(AnisetteVault.normalizedServer("http://ani.example.com/"), "https://ani.example.com")
        XCTAssertEqual(AnisetteVault.normalizedServer("https://ani.jkcoxson.com"), "https://ani.jkcoxson.com")
    }

    func testLogRedaction() {
        let redacted = AppLog.redact("login yuan.test@icloud.com password=abc123 token: xyz")
        XCTAssertFalse(redacted.contains("yuan.test@icloud.com"))
        XCTAssertFalse(redacted.contains("abc123"))
        XCTAssertTrue(redacted.contains("y***@icloud.com"))
    }

    func testNeedsReprovisionDetection() {
        XCTAssertTrue(AnisetteV3Provider.needsReprovision(
            AnisetteV3Error.server("not provisioned for this server (-45061); reprovision required: adi_pb is not modern-profile state")))
        XCTAssertTrue(AnisetteV3Provider.needsReprovision(AnisetteV3Error.server("Reprovision required")))
        XCTAssertFalse(AnisetteV3Provider.needsReprovision(AnisetteV3Error.server("client_info HTTP 502")))
        XCTAssertFalse(AnisetteV3Provider.needsReprovision(AnisetteV3Error.server("get_headers HTTP 500")))
    }

    func testProvisionedServerRoundtripAndLegacyDecode() throws {
        var state = AnisetteV3State.fresh()
        state.adiPB = Data([1, 2, 3])
        state.provisionedServer = "https://ani.example.com"
        let decoded = try JSONDecoder().decode(AnisetteV3State.self, from: JSONEncoder().encode(state))
        XCTAssertEqual(decoded, state)

        // 旧版状态 JSON 没有 provisionedServer 键，应能解码为 nil。
        let legacy = #"{"identifier":"AAECAwQFBgcICQoLDA0ODw==","adiPB":"AQID"}"#
        let legacyState = try JSONDecoder().decode(AnisetteV3State.self, from: Data(legacy.utf8))
        XCTAssertNil(legacyState.provisionedServer)
        XCTAssertTrue(legacyState.isProvisioned)
    }

    func testSessionExpiredDetection() {
        XCTAssertTrue(DeveloperServicesClient.isSessionExpired(code: 1100, message: "Your session has expired. Please log in."))
        XCTAssertTrue(DeveloperServicesClient.isSessionExpired(code: 1100, message: ""))
        XCTAssertTrue(DeveloperServicesClient.isSessionExpired(code: 0, message: "Your session has expired"))
        XCTAssertFalse(DeveloperServicesClient.isSessionExpired(code: 7460, message: "certificate exists"))
        XCTAssertFalse(DeveloperServicesClient.isSessionExpired(code: 35, message: "invalid team"))
    }
}
