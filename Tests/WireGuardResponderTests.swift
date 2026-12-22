import CryptoKit
import XCTest
@testable import LoopSign

final class WireGuardResponderTests: XCTestCase {

    // MARK: - BLAKE2s vectors (RFC 7693 / hashlib cross-check)

    func testBLAKE2sVectors() {
        XCTAssertEqual(hex(BLAKE2s.hash(Data())),
                       "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9")
        XCTAssertEqual(hex(BLAKE2s.hash(Data("abc".utf8))),
                       "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")
        XCTAssertEqual(hex(BLAKE2s.hash(Data("The quick brown fox jumps over the lazy dog".utf8))),
                       "606beeec743ccbeff6cbcdf5d5302aa855c256c29b88c8ed331ea1a6bf3c8812")
        // 多块输入（768 字节）
        let long = Data((0..<3).flatMap { _ in (0...255).map { UInt8($0) } })
        XCTAssertEqual(hex(BLAKE2s.hash(long)),
                       "b928a17862e211e99759ba8819280803a914cd3dee7c5d711a3b5185aa96a7b3")
        // 键控 16 字节输出（mac1 形态）
        let key = Data((0..<32).map { UInt8($0) })
        XCTAssertEqual(hex(BLAKE2s.hash(Data("abc".utf8), digestLength: 16, key: key)),
                       "61ba5f165c194692e09d12520cc4c74a")
    }

    // MARK: - Fixed public keys / config

    func testBuiltInKeysMatchConfig() throws {
        func publicKey(ofPrivateBase64 base64: String) throws -> Data {
            let raw = try XCTUnwrap(Data(base64Encoded: base64))
            return try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw).publicKey.rawRepresentation
        }
        XCTAssertEqual(try publicKey(ofPrivateBase64: WireGuardLoopbackConfig.responderPrivateKeyBase64),
                       Data(base64Encoded: WireGuardLoopbackConfig.responderPublicKeyBase64))
        XCTAssertEqual(try publicKey(ofPrivateBase64: WireGuardLoopbackConfig.clientPrivateKeyBase64),
                       Data(base64Encoded: WireGuardLoopbackConfig.clientPublicKeyBase64))

        let config = WireGuardLoopbackConfig.configText
        XCTAssertTrue(config.contains("PrivateKey = \(WireGuardLoopbackConfig.clientPrivateKeyBase64)"))
        XCTAssertTrue(config.contains("PublicKey = \(WireGuardLoopbackConfig.responderPublicKeyBase64)"))
        XCTAssertTrue(config.contains("Address = 10.7.0.10/24"))
        XCTAssertTrue(config.contains("AllowedIPs = 10.7.0.1/32"))
        XCTAssertTrue(config.contains("Endpoint = 127.0.0.1:51820"))
        XCTAssertFalse(config.contains("PersistentKeepalive"))
        XCTAssertFalse(config.contains("PresharedKey"))
        XCTAssertFalse(config.contains("DNS"))
    }

    // MARK: - Handshake + reflect roundtrip

    /// 密钥互换的第二个 Responder 扮演 WireGuard App：
    /// 未知 session 传输包 → 本端主动 initiation → 对端 response → 空包确认 → 反射往返。
    func testStartsOverWithUnknownSession() throws {
        let ours = WireGuardResponder()
        let app = WireGuardResponder(
            privateKey: Data(base64Encoded: WireGuardLoopbackConfig.clientPrivateKeyBase64)!,
            peerPublicKey: Data(base64Encoded: WireGuardLoopbackConfig.responderPublicKeyBase64)!
        )

        var stale = Data(count: 48)
        stale[0] = 4
        let initiation = try XCTUnwrap(ours.handle(stale))
        XCTAssertEqual(initiation.count, 148)
        XCTAssertNil(ours.handle(stale), "主动握手限频，2 秒内不重复发起")

        let response = try XCTUnwrap(app.handle(initiation))
        XCTAssertEqual(response.count, 92)
        let confirm = try XCTUnwrap(ours.handle(response))
        XCTAssertEqual(confirm.count, 32)
        XCTAssertNil(app.handle(confirm), "空包确认是 keepalive，不回复")

        // app 侧发一个 10.7.0.10 → 10.7.0.1 的 IPv4 包（填充到 32 字节）
        var packet = Data([0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 10, 7, 0, 10, 10, 7, 0, 1])
        packet.append(Data(count: 12))
        let appIndex = try XCTUnwrap(app.sessions.keys.first)
        var appSession = try XCTUnwrap(app.sessions[appIndex])
        let sent = appSession.sealPacket(packet)
        app.sessions[appIndex] = appSession

        let back = try XCTUnwrap(ours.handle(sent))
        let recvKey = try XCTUnwrap(app.sessions.values.first?.recvKey)
        let counter = [UInt8](back[8..<16]).enumerated().reduce(UInt64(0)) { $0 | (UInt64($1.element) << (8 * $1.offset)) }
        let plain = try XCTUnwrap(WireGuardResponder.open(
            key: recvKey, counter: counter, sealed: back.dropFirst(16), aad: Data()))
        XCTAssertEqual([UInt8](plain[12..<20]), [10, 7, 0, 1, 10, 7, 0, 10], "源/目的地址应已交换")
    }

    /// 正常 initiation 路径 + 重放同一 initiation 应被时间戳拒绝。
    func testInitiationAndReplayRejection() throws {
        let ours = WireGuardResponder()
        let app = WireGuardResponder(
            privateKey: Data(base64Encoded: WireGuardLoopbackConfig.clientPrivateKeyBase64)!,
            peerPublicKey: Data(base64Encoded: WireGuardLoopbackConfig.responderPublicKeyBase64)!
        )
        let initiation = try XCTUnwrap(app.initiate())
        let response = try XCTUnwrap(ours.handle(initiation))
        XCTAssertEqual(response.count, 92)
        XCTAssertNil(ours.handle(initiation), "同一时间戳的 initiation 重放应被拒绝")

        // 篡改 mac1 的包直接丢弃
        var tampered = initiation
        tampered[120] ^= 0xFF
        XCTAssertNil(WireGuardResponder().handle(tampered))
    }

    // MARK: - Reflect

    func testReflectSwapsAndTrims() throws {
        var packet = Data([0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 10, 7, 1, 1, 10, 7, 0, 1, 0, 0, 0])
        let reflected = try XCTUnwrap(WireGuardResponder.reflect(packet))
        XCTAssertEqual(reflected.count, 20)
        XCTAssertEqual([UInt8](reflected[12..<16]), [10, 7, 0, 1])
        XCTAssertEqual([UInt8](reflected[16..<20]), [10, 7, 1, 1])

        packet[0] = 0x60 // IPv6
        XCTAssertNil(WireGuardResponder.reflect(packet))
        XCTAssertNil(WireGuardResponder.reflect(Data(count: 10)))
    }

    // MARK: - Replay window

    func testReplayWindow() {
        var session = WireGuardResponder.Session(
            theirIndex: 0, sendKey: Data(count: 32), recvKey: Data(count: 32), createdAt: Date())
        XCTAssertTrue(session.acceptCounter(0))
        XCTAssertFalse(session.acceptCounter(0))
        XCTAssertTrue(session.acceptCounter(2))
        XCTAssertTrue(session.acceptCounter(1))
        XCTAssertFalse(session.acceptCounter(1))
        XCTAssertTrue(session.acceptCounter(100))
        XCTAssertFalse(session.acceptCounter(30))
    }

    private func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
}
