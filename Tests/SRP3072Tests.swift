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
        XCTAssertEqual(a, data("bc0e7cf5dc3babf67dcedbb3b140aacc6cac43f4336b43bbd5de48d6ea7c8eda66924e354255225bccad9debe21182e6bb050f3ff3e6cfbb62c229379968c70ca436ad649a0b051373184215eef046f6f1f2256838f958581f6c7b2b85fa4afe326a0e8a951d4489305331aff88a136fd8d108bcc95fceb7e557c889c828bd23fb0702f053e1ca6470fb3c76bce4843fc005c7ea675740f8550212656cfc8919d9db805a434a68229e0d9dfe43fc16dc680a5ce74b77cf374353b05759bc1da3a9dabde30a4209381c87ca83d9483abdf66b86f9b1cbda9ad82c62712b87ce6fb7069b8fc8df344261821a06d0dc5106af76d4245f3f7737a94dbc484b415555dc401842d3011204553ba9f611b02bc38de26eba1a76bf8350205a62c436ba1c3c7c69d59318bd107fd1c1f5d846b3142e85a5d49e522655e020ed1bfe1e186cf923bf328f0b9b4c6a8aa3266ed9125bb98d63827110713be7803122ee4603c54ea31863ce4b10aff31f9073cf63b94733b4f066e72d4ec35687047d5d0db160"))
        let (proof, key) = try session.process(
            salt: data("a1b2c3d4e5f60718293a4b5c6d7e8f90"), serverPublicKey: data("43c948b1abf803cbb6f3d8f0216dd22183923351a22493ba829d54cf402044bf67b6efbffa4071de136021ef6f5cba73083e6cd28d35756470322d9fa1dec604348308afdf7b5de5340835d991e31582ffca7ab7fe6e5385b387d92deb2dd87e6ecba730f0adc1fa3e9b6536140a8e3775fcdc3f7bb612bbd7886ac2ddd6d8abc9284c1a52c6eba89efe594f5e8902be505446c863cdb5760806769ea67d8dabaa1d8aba7e9e6f73fef8061dd4fa8c0776216217131450b2727a0aa14a97a3fe810625097d6f546d210b30ebc2e06a8ed0f07885e95e0ca98ba34d2e22e83526b160adea2a89fb4550c085c6de1de77856911aa643f939b87535e53dce934760e30986da67df2a8ea5d2a9fe0222cb7468eed22f7f646d8ac7f3919ef9e0db429f089b8d30c783d6f9f597a22bc83a0690db3a9f9fbdcc54bfb646abe0395e4ccb71d58d1f992777c8875ec863c0b7722f493fbd93246f19b6158974f8aba7563d7cb493a8cd7721cf9d522d836be919883f174375b20aca9a95c5b6dba00f22"), pin: "123456")
        XCTAssertEqual(proof, data("42b0e70224f62b2ccf80eaf53a9171629d9fa9e6690b496a33bfef4bc0f05e8f7b59c5877515269761b6e03a14c15a56e36f29aef6a32d51eae9b607df3c4527"))
        XCTAssertEqual(key, data("71c2b1161177c7823c0501b82ec2c5ab5788786e2bca2ac7cc623492543eff06b1526b8811977ebe3ae58607ecb9109c5f086672e1c694bff7b5a20a4a6547b3"))
        XCTAssertNoThrow(try session.verifyServerProof(data("57950376cffbf0c1f3c6ff75be172a5e6f407300557b23cf2f878253af41993b2ac48b95ff1961d5eab1f62c9e815b7945597bb87f07478781efece69a4fa16e")))
    }

    func testWrongPinFailsServerProof() throws {
        let session = try XCTUnwrap(PairSetupCrypto.SRPSession())
        _ = try session.begin(ephemeral: data("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"))
        let (_, _) = try session.process(
            salt: data("a1b2c3d4e5f60718293a4b5c6d7e8f90"), serverPublicKey: data("43c948b1abf803cbb6f3d8f0216dd22183923351a22493ba829d54cf402044bf67b6efbffa4071de136021ef6f5cba73083e6cd28d35756470322d9fa1dec604348308afdf7b5de5340835d991e31582ffca7ab7fe6e5385b387d92deb2dd87e6ecba730f0adc1fa3e9b6536140a8e3775fcdc3f7bb612bbd7886ac2ddd6d8abc9284c1a52c6eba89efe594f5e8902be505446c863cdb5760806769ea67d8dabaa1d8aba7e9e6f73fef8061dd4fa8c0776216217131450b2727a0aa14a97a3fe810625097d6f546d210b30ebc2e06a8ed0f07885e95e0ca98ba34d2e22e83526b160adea2a89fb4550c085c6de1de77856911aa643f939b87535e53dce934760e30986da67df2a8ea5d2a9fe0222cb7468eed22f7f646d8ac7f3919ef9e0db429f089b8d30c783d6f9f597a22bc83a0690db3a9f9fbdcc54bfb646abe0395e4ccb71d58d1f992777c8875ec863c0b7722f493fbd93246f19b6158974f8aba7563d7cb493a8cd7721cf9d522d836be919883f174375b20aca9a95c5b6dba00f22"), pin: "654321")
        XCTAssertThrowsError(try session.verifyServerProof(data("57950376cffbf0c1f3c6ff75be172a5e6f407300557b23cf2f878253af41993b2ac48b95ff1961d5eab1f62c9e815b7945597bb87f07478781efece69a4fa16e")))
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
        XCTAssertEqual(Data(bPub.prefix(length)), data("43c948b1abf803cbb6f3d8f0216dd22183923351a22493ba829d54cf402044bf67b6efbffa4071de136021ef6f5cba73083e6cd28d35756470322d9fa1dec604348308afdf7b5de5340835d991e31582ffca7ab7fe6e5385b387d92deb2dd87e6ecba730f0adc1fa3e9b6536140a8e3775fcdc3f7bb612bbd7886ac2ddd6d8abc9284c1a52c6eba89efe594f5e8902be505446c863cdb5760806769ea67d8dabaa1d8aba7e9e6f73fef8061dd4fa8c0776216217131450b2727a0aa14a97a3fe810625097d6f546d210b30ebc2e06a8ed0f07885e95e0ca98ba34d2e22e83526b160adea2a89fb4550c085c6de1de77856911aa643f939b87535e53dce934760e30986da67df2a8ea5d2a9fe0222cb7468eed22f7f646d8ac7f3919ef9e0db429f089b8d30c783d6f9f597a22bc83a0690db3a9f9fbdcc54bfb646abe0395e4ccb71d58d1f992777c8875ec863c0b7722f493fbd93246f19b6158974f8aba7563d7cb493a8cd7721cf9d522d836be919883f174375b20aca9a95c5b6dba00f22"))

        var m2 = Data(count: 64)
        var key = Data(count: 64)
        let aPub = data("bc0e7cf5dc3babf67dcedbb3b140aacc6cac43f4336b43bbd5de48d6ea7c8eda66924e354255225bccad9debe21182e6bb050f3ff3e6cfbb62c229379968c70ca436ad649a0b051373184215eef046f6f1f2256838f958581f6c7b2b85fa4afe326a0e8a951d4489305331aff88a136fd8d108bcc95fceb7e557c889c828bd23fb0702f053e1ca6470fb3c76bce4843fc005c7ea675740f8550212656cfc8919d9db805a434a68229e0d9dfe43fc16dc680a5ce74b77cf374353b05759bc1da3a9dabde30a4209381c87ca83d9483abdf66b86f9b1cbda9ad82c62712b87ce6fb7069b8fc8df344261821a06d0dc5106af76d4245f3f7737a94dbc484b415555dc401842d3011204553ba9f611b02bc38de26eba1a76bf8350205a62c436ba1c3c7c69d59318bd107fd1c1f5d846b3142e85a5d49e522655e020ed1bfe1e186cf923bf328f0b9b4c6a8aa3266ed9125bb98d63827110713be7803122ee4603c54ea31863ce4b10aff31f9073cf63b94733b4f066e72d4ec35687047d5d0db160")
        let m1 = data("42b0e70224f62b2ccf80eaf53a9171629d9fa9e6690b496a33bfef4bc0f05e8f7b59c5877515269761b6e03a14c15a56e36f29aef6a32d51eae9b607df3c4527")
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
        XCTAssertEqual(m2, data("57950376cffbf0c1f3c6ff75be172a5e6f407300557b23cf2f878253af41993b2ac48b95ff1961d5eab1f62c9e815b7945597bb87f07478781efece69a4fa16e"))
        XCTAssertEqual(key, data("71c2b1161177c7823c0501b82ec2c5ab5788786e2bca2ac7cc623492543eff06b1526b8811977ebe3ae58607ecb9109c5f086672e1c694bff7b5a20a4a6547b3"))
    }
}
