import XCTest
import CryptoKit
@testable import LoopSign

/// Pair-setup M5/M6 向量：独立实现（Python）生成。
final class PairSetupCryptoTests: XCTestCase {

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

    private var material: RpPairingMaterial {
        RpPairingMaterial(
            privateKey: data("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
            publicKey: data("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"),
            identifier: "test-identifier-0001",
            altIRK: nil)
    }

    func testBuildM5MatchesVector() throws {
        let sessionKey = data("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
        let m5 = try PairSetupCrypto.buildM5(
            material: material, sessionKey: sessionKey, sendingHost: "LoopSign")
        XCTAssertEqual(m5.count, 315)
        let items = try TLV8.decode(m5)
        XCTAssertEqual(TLV8.value(items, tag: .state), Data([0x05]))
        let encrypted = try XCTUnwrap(TLV8.value(items, tag: .encryptedData))
        let setupKey = HKDF<SHA512>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: sessionKey),
            salt: Data("Pair-Setup-Encrypt-Salt".utf8),
            info: Data("Pair-Setup-Encrypt-Info".utf8),
            outputByteCount: 32)
        let plaintext = try PairVerifyCrypto.chachaDecrypt(
            key: setupKey.withUnsafeBytes { Data(Array($0)) },
            nonce: PairVerifyCrypto.pvNonce("PS-Msg05"),
            ciphertext: encrypted)
        let sub = try TLV8.decode(plaintext)
        XCTAssertEqual(TLV8.value(sub, tag: .identifier), Data("test-identifier-0001".utf8))
        XCTAssertEqual(TLV8.value(sub, tag: .publicKey), data("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"))
        XCTAssertEqual(TLV8.value(sub, tag: .info), data("e7496163636f756e74494454746573742d6964656e7469666965722d3030303146616c7449524b80e9e82dc06a49796b566f540019b1c77b466274416464725131313a32323a33333a34343a35353a3636436d616376112233445566456d6f64656c4e636f6d70757465722d6d6f64656c446e616d65484c6f6f705369676e5b72656d6f746570616972696e675f73657269616c5f6e756d6265724c414141414141414141414141"))
        let signature = try XCTUnwrap(TLV8.value(sub, tag: .signature))
        let signSalt = HKDF<SHA512>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: sessionKey),
            salt: Data("Pair-Setup-Controller-Sign-Salt".utf8),
            info: Data("Pair-Setup-Controller-Sign-Info".utf8),
            outputByteCount: 32)
        let signBuffer = signSalt.withUnsafeBytes { Data(Array($0)) } + Data("test-identifier-0001".utf8) + data("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8")
        let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: data("03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"))
        XCTAssertTrue(publicKey.isValidSignature(signature, for: signBuffer))
    }

    func testParseM6() throws {
        let record = try PairSetupCrypto.parseM6(data("06010605c9f35b90034ad7ba86ba2a904db882e2640e0b44dc573c967bd5f6a1c999c078cce757ecf2533504d21a487ecd1e73d4e9d2ee6e7346178b7cab97b8f438f9ce3be7ea32806e0cd901403c047a0d733915518e412ef9a3190741da6ba2744bbae54d5acb272b7aa445f79a0ad9624c31a504be219e075af7c16c4c22141db5a8bb941d4a79c8023eb1aba50a17fcd2da8c60b2306b6fbab77b8cffd7ace3c904cfff52562353cc04bac084dd77b4f7596f133e503b212761d2935f894465dd55a286aa06b56288a57a60"), sessionKey: data("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"))
        XCTAssertEqual(record.identifier, "device-identifier-0001")
        XCTAssertEqual(record.publicKey, data("29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7"))
        XCTAssertEqual(record.altIRK, data("000102030405060708090a0b0c0d0e0f"))
    }

    func testUUIDv3() {
        XCTAssertEqual(RpPairingMaterial.uuidV3DNS(name: "LoopSign"), "e88f5028-b485-359c-bfdf-b372de0e3a42")
    }

    func testGenerateAndPlistRoundtrip() throws {
        let generated = RpPairingMaterial.generate(sendingHost: "LoopSign")
        XCTAssertEqual(generated.identifier, "e88f5028-b485-359c-bfdf-b372de0e3a42")
        XCTAssertEqual(generated.privateKey.count, 32)
        let parsed = try RpPairingMaterial.parse(try generated.plistData())
        XCTAssertEqual(parsed, generated)
    }

    func testParseM2AndM4() throws {
        let m2 = TLV8.encode([(.state, Data([0x02])), (.salt, Data(repeating: 7, count: 16)), (.publicKey, Data(repeating: 9, count: 384))])
        let parsed = try PairSetupCrypto.parseM2(m2)
        XCTAssertEqual(parsed.salt.count, 16)
        XCTAssertEqual(parsed.serverPublicKey.count, 384)
        let m4 = TLV8.encode([(.state, Data([0x04])), (.proof, Data(repeating: 3, count: 64))])
        XCTAssertEqual(try PairSetupCrypto.parseM4(m4).count, 64)
        XCTAssertThrowsError(try PairSetupCrypto.parseM2(TLV8.encode([(.error, Data([0x02]))])))
    }
}
