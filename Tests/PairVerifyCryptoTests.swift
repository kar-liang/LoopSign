import XCTest
import CryptoKit
@testable import LoopSign

/// Pair-Verify 向量由独立实现（Python cryptography）生成，钉死 HKDF/ChaCha/Ed25519/X25519 语义。
final class PairVerifyCryptoTests: XCTestCase {
    private func hex(_ string: String) -> Data {
        var data = Data()
        var index = string.startIndex
        while index < string.endIndex {
            let next = string.index(index, offsetBy: 2)
            data.append(UInt8(string[index..<next], radix: 16)!)
            index = next
        }
        return data
    }

    func testX25519SharedSecret() throws {
        let hostPriv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
        XCTAssertEqual(hostPriv.publicKey.rawRepresentation, hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"))
        let devicePub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: hex("145a0f9fa984e623b672bc3a69c116c8dfbcb56559e38173bb8ecd37a2bb2641"))
        let shared = try hostPriv.sharedSecretFromKeyAgreement(with: devicePub)
        XCTAssertEqual(shared.withUnsafeBytes { Data($0) }, hex("f073b5c8b24fedbb2a896a5f83486bafe0ab0cb27faab4fceb45cb89b24c8720"))
    }

    func testEncryptionKeyDerivation() {
        XCTAssertEqual(PairVerifyCrypto.encryptionKey(sharedSecret: hex("f073b5c8b24fedbb2a896a5f83486bafe0ab0cb27faab4fceb45cb89b24c8720")), hex("2f907fec560e753ccc5df7e845133b676f4762340ebce7faa6993d270be35e57"))
    }

    func testMainKeysDerivation() {
        let keys = PairVerifyCrypto.mainKeys(encryptionKey: hex("2f907fec560e753ccc5df7e845133b676f4762340ebce7faa6993d270be35e57"))
        XCTAssertEqual(keys.client, hex("b3ce00a75061e5d5700f0bec130eb9c52a4f4ac5bbc50f2cae24949c1b095db3"))
        XCTAssertEqual(keys.server, hex("b96ed358398ec01f1ff999f398a4bec8be9e217cf5a9438af20b8cd101c1a29a"))
    }

    func testBuildM1() {
        XCTAssertEqual(PairVerifyCrypto.buildM1(hostPublicKey: hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")), hex("06010103208520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"))
    }

    func testBuildM3MatchesVector() throws {
        let material = RpPairingMaterial(privateKey: hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"), publicKey: hex("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"), identifier: "test-identifier-0001", altIRK: nil)
        let m3 = try PairVerifyCrypto.buildM3(material: material, hostPublicKey: hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"), devicePublicKey: hex("145a0f9fa984e623b672bc3a69c116c8dfbcb56559e38173bb8ecd37a2bb2641"), encryptionKey: hex("2f907fec560e753ccc5df7e845133b676f4762340ebce7faa6993d270be35e57"))
        XCTAssertEqual(m3, hex("0601030568b2cd10ce288ae6a488f5e8335b7987a69f662802af6379f70e27a44a5a226e7bd439bb5feab7622d94eb774bf74b06c6d596c3f60b4fdf3f6735079bf9bc04c869b40f0de712a117716da78a33dd7d95a8167295c97ab579034cf3f5dbfe30d886359c642082ba2b"))
    }

    func testParseM2AndDeviceError() throws {
        // 构造 M2：State=2 + PublicKey + EncryptedData（用 PV-Msg02 加密的子 TLV8 冒充设备证明）
        let subTLV = hex("0114746573742d6964656e7469666965722d303030310a40244bb2053ac9f9da8c29698cd751da7e6a289134193f61ba3a718bf26d712be44efe1e1cb505be368e03e408310dcf1abeeeb991f42944bb05d768b6d0f8c104")
        let proof = try PairVerifyCrypto.chachaEncrypt(key: hex("2f907fec560e753ccc5df7e845133b676f4762340ebce7faa6993d270be35e57"), nonce: PairVerifyCrypto.pvNonce("PV-Msg02"), plaintext: subTLV)
        let m2 = TLV8.encode([(.state, Data([0x02])), (.publicKey, hex("145a0f9fa984e623b672bc3a69c116c8dfbcb56559e38173bb8ecd37a2bb2641")), (.encryptedData, proof)])
        let parsed = try PairVerifyCrypto.parseM2(m2)
        XCTAssertEqual(parsed.devicePublicKey, hex("145a0f9fa984e623b672bc3a69c116c8dfbcb56559e38173bb8ecd37a2bb2641"))
        let decrypted = PairVerifyCrypto.decryptDeviceProof(encryptedData: parsed.encryptedData, encryptionKey: hex("2f907fec560e753ccc5df7e845133b676f4762340ebce7faa6993d270be35e57"))
        XCTAssertEqual(decrypted?.identifier, "test-identifier-0001")
        XCTAssertEqual(decrypted?.signature, hex("244bb2053ac9f9da8c29698cd751da7e6a289134193f61ba3a718bf26d712be44efe1e1cb505be368e03e408310dcf1abeeeb991f42944bb05d768b6d0f8c104"))

        let errorTLV = TLV8.encode([(.state, Data([0x02])), (.error, Data([0x02]))])
        XCTAssertThrowsError(try PairVerifyCrypto.parseM2(errorTLV)) { error in
            XCTAssertEqual(error as? PairVerifyCrypto.CryptoError, .deviceError)
        }
        let shortTLV = TLV8.encode([(.publicKey, Data([1, 2, 3]))])
        XCTAssertThrowsError(try PairVerifyCrypto.parseM2(shortTLV)) { error in
            XCTAssertEqual(error as? PairVerifyCrypto.CryptoError, .missingDevicePublicKey(actual: 3))
        }
    }

    func testStreamCryptoVectors() throws {
        let request = Data("{\"request\":{\"_0\":{\"createListener\":{\"key\":\"AAAA\",\"transportProtocolType\":\"tcp\"}}}}".utf8)
        let ct = try PairVerifyCrypto.encryptStream(plaintext: request, key: hex("b3ce00a75061e5d5700f0bec130eb9c52a4f4ac5bbc50f2cae24949c1b095db3"), sequence: 0)
        XCTAssertEqual(ct, hex("26517a6915908a7fe9a65e1b6b8404b31c1a81e8ce3272567c408c9f7256c7c52c452b52ac2e77de8a208fb43ea27348b945bd63a9a1755e2a999a8ed75f44bc4f8d8cc88bf53eec3b74ed3f639247e5e44c503256d0f9524db20a65b55172bd5502"))
        let response = try PairVerifyCrypto.decryptStream(ciphertext: hex("cdf96f505ca1dc8a2930b83d58c148be5e43466bb62575dc3802e02e790717780ba58e73fd3508ffd1dfffe1fd094b0eac5b5919eaebb798d6e1c75dbff374d419e71721b8"), key: hex("b96ed358398ec01f1ff999f398a4bec8be9e217cf5a9438af20b8cd101c1a29a"), sequence: 0)
        XCTAssertEqual(String(decoding: response, as: UTF8.self), "{\"response\":{\"_1\":{\"createListener\":{\"port\":49153}}}}")
        // 序号错位必须解密失败
        XCTAssertThrowsError(try PairVerifyCrypto.decryptStream(ciphertext: hex("cdf96f505ca1dc8a2930b83d58c148be5e43466bb62575dc3802e02e790717780ba58e73fd3508ffd1dfffe1fd094b0eac5b5919eaebb798d6e1c75dbff374d419e71721b8"), key: hex("b96ed358398ec01f1ff999f398a4bec8be9e217cf5a9438af20b8cd101c1a29a"), sequence: 1))
    }

    func testStreamNonceLayout() {
        XCTAssertEqual(PairVerifyCrypto.streamNonce(sequence: 0), Data(count: 12))
        XCTAssertEqual(PairVerifyCrypto.streamNonce(sequence: 0x0102030405060708),
                       Data([0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0, 0, 0, 0]))
    }
}
