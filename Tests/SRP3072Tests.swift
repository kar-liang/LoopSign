import XCTest
@testable import LoopSign

/// SRP-3072 离线向量：独立实现（Python 大整数 SRP 服务器+客户端互验）生成。
final class SRP3072Tests: XCTestCase {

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

    func testClientVectors() throws {
        let session = try XCTUnwrap(PairSetupCrypto.SRPSession())
        let a = try session.begin(ephemeral: data("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"))
        XCTAssertEqual(a, data("01a4d23248a891eb703270b3e14790101f41f48217913c3114c445168cc67c4fde759fcde72e96632fcdb9982044f73a043007a304493c993b05634d050791acd4d3b93318f082b91c8d152edbcd7ce272d495b570bca35df3b556aa1f4c35962f93510a2002ba578309ec3e31cb1ef7f811774e2eca2ce62fdebd21c918fd5b267d39b4fa960daad0e377ef2f9e686f41f1798cd3516c4d3e33a29f329afa929da12351d8d76846f6d4e8aa60eacf5bcd734f33f25adf2b023ff3b7379c970db7a1f0e0d6886d58ab9f2ccf528758b08777eb75342efb12328394ed5974b83419f8dca2903d0b818d8378e22fb30b8e95e2285030deaf02da7c5a4fc72de35bd07b358ecd35fd096d9551353a80ebe9a60373ee0be810f80ed519782f06e489055e8a9ca7f070e2ecfbc43361a82cb37d9af9592041c8c10a312af2c105dab789977c9e71e81365d87ee059471c0cd6d8d09e79976c45993ec1586e975d2de2c19526ea7a113be7a46f82dfe7e7752b304d0bd900cfb21855dbe6c01d69a8"))
        let (proof, key) = try session.process(
            salt: data("a1b2c3d4e5f60718293a4b5c6d7e8f90"), serverPublicKey: data("0b6640f1368f775bf8afdadd73e20062d3651f3f3338ed4b5eec1302a848687d30924d50bf502bfed3a96ce0c0bdda21cef7aafd98a8ae04e292d5b2dab61617119fc02bd8d21077423b51fa3e79b6a5b23ae3f5986fbeb7f32606962083010d8f8efeb69575b5cf6185a0eae4408c1c1c8ecbeb2608c8b3c8841beb5f1e29fa66d8d5fe598d79623df5307f7aedd760d899ffbd0f62fff44bfb2de758e3c5aa63aacf126d60b708ae9f24840d24eeafc5b0df4ed0f228e55191e101bedf141f48a67ea73b3a47a183485ae5dfde7edd2cef2afd72873607f7bc570420056675ea20fe9e5a6919f929aa941cd8087ddcdf6a98b53cea9962f5b5c883b83f8607e024753d1dc3691307a9c5ccc12d4e7d05dbd09063a91364403a66aff4a12211ee509f7559955d2459285f9aede8a1f40b9b0daf55f4caf2c0580bb394ee4cba769b602cfd57455cd088b0f91854339e3c154432fb2a4b3bbb7576ba27a8d522ade741dd47b5ff12210818907240cd69d65b77a1a278f3b3d37e5c0fa2b730"), pin: "123456")
        XCTAssertEqual(proof, data("b387565197187dc4e1bd6d5026478a86547178186c6132577641b53b6d3fb03f5c81bfcfdff6fc6c48899ddf30e794d71c4917b2c837028d4f87c602d3204f59"))
        XCTAssertEqual(key, data("ea1151037e92002188d1eac167d409efc6960b6d17e3c70929a6e3898d6458e38674e22ca287f7e5a45573f4ff0eae0e7e977e7a83c6462e8c67d857aff5f86d"))
        XCTAssertNoThrow(try session.verifyServerProof(data("78fcde66e4bceb5d3cec9eaed69cf155b492f3bb3c2853050b36a7cb1ce0628708069e909099c2582aeff2fa9d0447e072577760f598dc297bb4bce3349cac47")))
    }

    func testWrongPinFailsServerProof() throws {
        let session = try XCTUnwrap(PairSetupCrypto.SRPSession())
        _ = try session.begin(ephemeral: data("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"))
        let (_, _) = try session.process(
            salt: data("a1b2c3d4e5f60718293a4b5c6d7e8f90"), serverPublicKey: data("0b6640f1368f775bf8afdadd73e20062d3651f3f3338ed4b5eec1302a848687d30924d50bf502bfed3a96ce0c0bdda21cef7aafd98a8ae04e292d5b2dab61617119fc02bd8d21077423b51fa3e79b6a5b23ae3f5986fbeb7f32606962083010d8f8efeb69575b5cf6185a0eae4408c1c1c8ecbeb2608c8b3c8841beb5f1e29fa66d8d5fe598d79623df5307f7aedd760d899ffbd0f62fff44bfb2de758e3c5aa63aacf126d60b708ae9f24840d24eeafc5b0df4ed0f228e55191e101bedf141f48a67ea73b3a47a183485ae5dfde7edd2cef2afd72873607f7bc570420056675ea20fe9e5a6919f929aa941cd8087ddcdf6a98b53cea9962f5b5c883b83f8607e024753d1dc3691307a9c5ccc12d4e7d05dbd09063a91364403a66aff4a12211ee509f7559955d2459285f9aede8a1f40b9b0daf55f4caf2c0580bb394ee4cba769b602cfd57455cd088b0f91854339e3c154432fb2a4b3bbb7576ba27a8d522ade741dd47b5ff12210818907240cd69d65b77a1a278f3b3d37e5c0fa2b730"), pin: "654321")
        XCTAssertThrowsError(try session.verifyServerProof(data("78fcde66e4bceb5d3cec9eaed69cf155b492f3bb3c2853050b36a7cb1ce0628708069e909099c2582aeff2fa9d0447e072577760f598dc297bb4bce3349cac47")))
    }

    func testServerVectors() throws {
        let server = try XCTUnwrap(ls_ps_server_create())
        defer { ls_ps_server_destroy(server) }
        var bPub = Data(count: 384)
        var length = 0
        let salt = data("a1b2c3d4e5f60718293a4b5c6d7e8f90")
        let pin = Data("123456".utf8)
        let b = data("2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40")
        let ok: Int32 = salt.withUnsafeBytes { s in
            pin.withUnsafeBytes { p in
                b.withUnsafeBytes { bb in
                    bPub.withUnsafeMutableBytes { out in
                        ls_ps_server_begin(server,
                                           s.bindMemory(to: UInt8.self).baseAddress, salt.count,
                                           p.bindMemory(to: UInt8.self).baseAddress, pin.count,
                                           bb.bindMemory(to: UInt8.self).baseAddress, b.count,
                                           out.bindMemory(to: UInt8.self).baseAddress, 384, &length)
                    }
                }
            }
        }
        XCTAssertEqual(ok, 1)
        XCTAssertEqual(Data(bPub.prefix(length)), data("0b6640f1368f775bf8afdadd73e20062d3651f3f3338ed4b5eec1302a848687d30924d50bf502bfed3a96ce0c0bdda21cef7aafd98a8ae04e292d5b2dab61617119fc02bd8d21077423b51fa3e79b6a5b23ae3f5986fbeb7f32606962083010d8f8efeb69575b5cf6185a0eae4408c1c1c8ecbeb2608c8b3c8841beb5f1e29fa66d8d5fe598d79623df5307f7aedd760d899ffbd0f62fff44bfb2de758e3c5aa63aacf126d60b708ae9f24840d24eeafc5b0df4ed0f228e55191e101bedf141f48a67ea73b3a47a183485ae5dfde7edd2cef2afd72873607f7bc570420056675ea20fe9e5a6919f929aa941cd8087ddcdf6a98b53cea9962f5b5c883b83f8607e024753d1dc3691307a9c5ccc12d4e7d05dbd09063a91364403a66aff4a12211ee509f7559955d2459285f9aede8a1f40b9b0daf55f4caf2c0580bb394ee4cba769b602cfd57455cd088b0f91854339e3c154432fb2a4b3bbb7576ba27a8d522ade741dd47b5ff12210818907240cd69d65b77a1a278f3b3d37e5c0fa2b730"))

        var m2 = Data(count: 64)
        var key = Data(count: 64)
        let aPub = data("01a4d23248a891eb703270b3e14790101f41f48217913c3114c445168cc67c4fde759fcde72e96632fcdb9982044f73a043007a304493c993b05634d050791acd4d3b93318f082b91c8d152edbcd7ce272d495b570bca35df3b556aa1f4c35962f93510a2002ba578309ec3e31cb1ef7f811774e2eca2ce62fdebd21c918fd5b267d39b4fa960daad0e377ef2f9e686f41f1798cd3516c4d3e33a29f329afa929da12351d8d76846f6d4e8aa60eacf5bcd734f33f25adf2b023ff3b7379c970db7a1f0e0d6886d58ab9f2ccf528758b08777eb75342efb12328394ed5974b83419f8dca2903d0b818d8378e22fb30b8e95e2285030deaf02da7c5a4fc72de35bd07b358ecd35fd096d9551353a80ebe9a60373ee0be810f80ed519782f06e489055e8a9ca7f070e2ecfbc43361a82cb37d9af9592041c8c10a312af2c105dab789977c9e71e81365d87ee059471c0cd6d8d09e79976c45993ec1586e975d2de2c19526ea7a113be7a46f82dfe7e7752b304d0bd900cfb21855dbe6c01d69a8")
        let m1 = data("b387565197187dc4e1bd6d5026478a86547178186c6132577641b53b6d3fb03f5c81bfcfdff6fc6c48899ddf30e794d71c4917b2c837028d4f87c602d3204f59")
        let verified: Int32 = aPub.withUnsafeBytes { a in
            m1.withUnsafeBytes { m in
                m2.withUnsafeMutableBytes { m2Out in
                    key.withUnsafeMutableBytes { keyOut in
                        ls_ps_server_verify(server,
                                            a.bindMemory(to: UInt8.self).baseAddress, aPub.count,
                                            m.bindMemory(to: UInt8.self).baseAddress, m1.count,
                                            m2Out.bindMemory(to: UInt8.self).baseAddress,
                                            keyOut.bindMemory(to: UInt8.self).baseAddress)
                    }
                }
            }
        }
        XCTAssertEqual(verified, 1)
        XCTAssertEqual(m2, data("78fcde66e4bceb5d3cec9eaed69cf155b492f3bb3c2853050b36a7cb1ce0628708069e909099c2582aeff2fa9d0447e072577760f598dc297bb4bce3349cac47"))
        XCTAssertEqual(key, data("ea1151037e92002188d1eac167d409efc6960b6d17e3c70929a6e3898d6458e38674e22ca287f7e5a45573f4ff0eae0e7e977e7a83c6462e8c67d857aff5f86d"))
    }
}
