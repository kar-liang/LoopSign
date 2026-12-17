import XCTest
import CryptoKit
@testable import LoopSign

/// Pair-verify 离线向量：独立实现（Python cryptography）生成，
/// 语义对齐 idevice 源码：pairVerifyKey 只用于 M3；主通道密钥从原始共享秘密派生。
final class PairVerifyCryptoTests: XCTestCase {

    private func data(_ hex: String) -> Data {
        var bytes = [UInt8]()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            bytes.append(UInt8(hex[index..<next], radix: 16)!)
            index = next
        }
        return Data(bytes)
    }

    func testSharedSecretAndKeys() throws {
        let host = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: data("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
        let devicePublicKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: data("145a0f9fa984e623b672bc3a69c116c8dfbcb56559e38173bb8ecd37a2bb2641"))
        let shared = try host.sharedSecretFromKeyAgreement(with: devicePublicKey)
        let sharedData = shared.withUnsafeBytes { Data($0) }
        XCTAssertEqual(sharedData, data("f073b5c8b24fedbb2a896a5f83486bafe0ab0cb27faab4fceb45cb89b24c8720"))
        XCTAssertEqual(PairVerifyCrypto.pairVerifyKey(sharedSecret: sharedData), data("2f907fec560e753ccc5df7e845133b676f4762340ebce7faa6993d270be35e57"))
        let keys = PairVerifyCrypto.mainKeys(sharedSecret: sharedData)
        XCTAssertEqual(keys.client, data("1b67e47e1a5873dc64b0c6aa87bfdbb9aa373ff28754402d820596f0a896b159"))
        XCTAssertEqual(keys.server, data("c757f8061d59ff68731d50597ee5361e46bbd543bcff5f7b15d71021b716b06b"))
    }

    func testBuildM1AndM3() throws {
        let host = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: data("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
        let m1 = PairVerifyCrypto.buildM1(hostPublicKey: host.publicKey.rawRepresentation)
        XCTAssertEqual(m1, data("06010103208520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"))

        let material = RpPairingMaterial(
            privateKey: data("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
            publicKey: data("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"),
            identifier: "test-identifier-0001",
            altIRK: nil)
        let m3 = try PairVerifyCrypto.buildM3(
            material: material,
            hostPublicKey: host.publicKey.rawRepresentation,
            devicePublicKey: data("145a0f9fa984e623b672bc3a69c116c8dfbcb56559e38173bb8ecd37a2bb2641"),
            pairVerifyKey: data("2f907fec560e753ccc5df7e845133b676f4762340ebce7faa6993d270be35e57"))
        XCTAssertEqual(m3, data("0601030568b2cd10ce288ae6a488f5e8335b7987a69f662802af6379f70e27a44a5a226e7bd439bb5feab7622d94eb774bf74b06c6d596c3f60b4fdf3f6735079bf9bc04c869b40f0de712a117716da78a33dd7d95a8167295c97ab579034cf3f5dbfe30d886359c642082ba2b"))
        let items = try TLV8.decode(m3)
        XCTAssertEqual(TLV8.value(items, tag: .encryptedData), data("b2cd10ce288ae6a488f5e8335b7987a69f662802af6379f70e27a44a5a226e7bd439bb5feab7622d94eb774bf74b06c6d596c3f60b4fdf3f6735079bf9bc04c869b40f0de712a117716da78a33dd7d95a8167295c97ab579034cf3f5dbfe30d886359c642082ba2b"))
    }


    func testSignatureMatchesVector() throws {
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: data("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
        XCTAssertEqual(key.publicKey.rawRepresentation, data("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"))
        let material = RpPairingMaterial(
            privateKey: data("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
            publicKey: data("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"),
            identifier: "test-identifier-0001",
            altIRK: nil)
        let signature = try material.sign(data("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a746573742d6964656e7469666965722d30303031145a0f9fa984e623b672bc3a69c116c8dfbcb56559e38173bb8ecd37a2bb2641"))
        XCTAssertEqual(signature, data("244bb2053ac9f9da8c29698cd751da7e6a289134193f61ba3a718bf26d712be44efe1e1cb505be368e03e408310dcf1abeeeb991f42944bb05d768b6d0f8c104"))
    }

    func testM3DecryptBackMatchesSubTLV() throws {
        let host = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: data("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
        let material = RpPairingMaterial(
            privateKey: data("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
            publicKey: data("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"),
            identifier: "test-identifier-0001",
            altIRK: nil)
        let m3 = try PairVerifyCrypto.buildM3(
            material: material,
            hostPublicKey: host.publicKey.rawRepresentation,
            devicePublicKey: data("145a0f9fa984e623b672bc3a69c116c8dfbcb56559e38173bb8ecd37a2bb2641"),
            pairVerifyKey: data("2f907fec560e753ccc5df7e845133b676f4762340ebce7faa6993d270be35e57"))
        let items = try TLV8.decode(m3)
        let encrypted = try XCTUnwrap(TLV8.value(items, tag: .encryptedData))
        let plaintext = try PairVerifyCrypto.chachaDecrypt(
            key: data("2f907fec560e753ccc5df7e845133b676f4762340ebce7faa6993d270be35e57"), nonce: PairVerifyCrypto.pvNonce("PV-Msg03"), ciphertext: encrypted)
        XCTAssertEqual(plaintext, data("0114746573742d6964656e7469666965722d303030310a40244bb2053ac9f9da8c29698cd751da7e6a289134193f61ba3a718bf26d712be44efe1e1cb505be368e03e408310dcf1abeeeb991f42944bb05d768b6d0f8c104"))
        let sub = try TLV8.decode(plaintext)
        XCTAssertEqual(TLV8.value(sub, tag: .identifier), Data("test-identifier-0001".utf8))
        XCTAssertEqual(TLV8.value(sub, tag: .signature), data("244bb2053ac9f9da8c29698cd751da7e6a289134193f61ba3a718bf26d712be44efe1e1cb505be368e03e408310dcf1abeeeb991f42944bb05d768b6d0f8c104"))
    }

    func testStreamEncryptionVectors() throws {
        let keys = PairVerifyCrypto.mainKeys(sharedSecret: data("f073b5c8b24fedbb2a896a5f83486bafe0ab0cb27faab4fceb45cb89b24c8720"))
        let request = try PairVerifyCrypto.encryptStream(
            plaintext: data("7b2272657175657374223a7b225f30223a7b226372656174654c697374656e6572223a7b226b6579223a2241414141222c227472616e73706f727450726f746f636f6c54797065223a22746370227d7d7d7d"), key: keys.client, sequence: 0)
        XCTAssertEqual(request, data("6006ac7ac84553b6e229eae06165cc67909281c1852b776902ed7ab3cbac5e170544d4619e501a753b546a9aeddfffaf3c76cec0b746a3dd7247d211f1d0a9cf32b226486bc1fe059f444c456a0c3a2676637f3658418fef539c11d86420d964b392"))
        let response = try PairVerifyCrypto.decryptStream(
            ciphertext: data("31e55f0efec07dc99dfd8f8a9e1a40de125bf30310b4dcb55dd745ff6a5f9c65c5c3dfe526a8807984850a9ffdd5dbd29085adf0037978a51936b9ff309c81f04a42cbb2b8"), key: keys.server, sequence: 0)
        XCTAssertEqual(response, data("7b22726573706f6e7365223a7b225f31223a7b226372656174654c697374656e6572223a7b22706f7274223a34393135337d7d7d7d"))
    }

    func testParseM2Errors() throws {
        let errorTLV = TLV8.encode([(.error, Data([0x02]))])
        XCTAssertThrowsError(try PairVerifyCrypto.parseM2(errorTLV)) { error in
            XCTAssertEqual(error as? PairVerifyCrypto.CryptoError, .deviceError)
        }
        let shortTLV = TLV8.encode([(.publicKey, Data(repeating: 1, count: 16))])
        XCTAssertThrowsError(try PairVerifyCrypto.parseM2(shortTLV))
    }
}
