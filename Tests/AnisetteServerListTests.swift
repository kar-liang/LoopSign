import XCTest
@testable import LoopSign

/// anisette 服务器列表逻辑与 identifier 指纹格式。
final class AnisetteServerListTests: XCTestCase {
    /// 用户填了服务器就只用那一台，不追加默认回退。
    func testConfiguredServerIsUsedAlone() {
        XCTAssertEqual(AnisetteVault.serverList(configured: "https://ani3.stikstore.app"),
                       ["https://ani3.stikstore.app"])
        // 无 scheme / 带尾随斜杠时规范化后仍只有一台
        XCTAssertEqual(AnisetteVault.serverList(configured: " example.com/ "),
                       ["https://example.com"])
    }

    /// 留空（含纯空白）按默认顺序：ani3 → mac-ani → new.ani。
    func testEmptyConfiguredUsesDefaultOrder() {
        let expected = ["https://ani3.stikstore.app",
                        "https://mac-ani.jkcoxson.com",
                        "https://new.ani.sidestore.io"]
        XCTAssertEqual(AnisetteVault.serverList(configured: ""), expected)
        XCTAssertEqual(AnisetteVault.serverList(configured: "  \n "), expected)
    }

    /// 指纹是 8 位小写 hex，不包含 identifier 原文的任何编码形式。
    func testIdentifierFingerprintFormat() {
        let identifier = Data((0..<16).map { UInt8($0) })
        let state = AnisetteV3State(identifier: identifier, adiPB: nil)
        let fingerprint = state.identifierFingerprint
        XCTAssertEqual(fingerprint.count, 8)
        XCTAssertTrue(fingerprint.allSatisfy { $0.isHexDigit && !$0.isUppercase })
        XCTAssertFalse(fingerprint.contains(identifier.base64EncodedString()))
        // 同一 identifier 指纹稳定，不同 identifier 指纹不同
        XCTAssertEqual(state.identifierFingerprint, fingerprint)
        let other = AnisetteV3State(identifier: Data(repeating: 0xFF, count: 16), adiPB: nil)
        XCTAssertNotEqual(other.identifierFingerprint, fingerprint)
    }
}
