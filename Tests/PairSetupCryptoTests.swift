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
        let m5 = try PairSetupCrypto.buildM5(
            material: material, sessionKey: data("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"), sendingHost: "LoopSign")
        XCTAssertEqual(m5, data("05ff962f973d185a3265d9db9908a419376d2b61ea9691c454839a5ed153b5122af0fc1c653523fe17ecabc428f26fb771e0e757750b19a7c4b09842f0dc5f2379752a65b0aab092b8286c1a3b46c37ff517dc7d21861baa1dbd020ae64b8f1d1a40e6107f237eb952a222159e001bd15a4844bc512b2d545a11ab1c50c70adbcdbb5ac9cf09233750279ca817c1b1d72c68ade6866ba4e986cec49a837b6316eca8369acc26ab8e11339e1d2a745b7aee9ecd20c760c2a67a4dd90ea7bf217d5129b0253a2cfa13d1511df309bae327237ceeb68663360e49d9b83159194ef85cb06a6ba5bbb176bf57b162734291d9077aac0d46607931a8a3cbe3f397845eea0535eb8ba6ed22d4c1d1e6c0a475d6146e1073eaf76208a1dec378db9b7db60f87fcb9eab7bac380db433a22445685fdc554c9f4c5b7fa060105"))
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
