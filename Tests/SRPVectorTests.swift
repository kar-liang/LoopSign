import XCTest

/// 离线 SRP 向量对拍：向量由独立 Python 实现（RFC 5054 2048 位 + Apple x 派生规则）生成，
/// 与 srp 库默认编码一致（u 用定宽 A/B，proof 用最小编码，K = H(最小 S)）。
/// 本测试在 CI 模拟器上运行，不接触 Apple 服务器——登录修复先过这一关，再上真机。
final class SRPVectorTests: XCTestCase {

    private struct Vector {
        let username: String
        let password: String
        let protocolName: String
        let iterations: Int
        let saltHex: String
        let ephemeralHex: String
        let expectedAHex: String
        let serverBHex: String
        let expectedM1Hex: String
        let expectedM2Hex: String
        let expectedKHex: String
    }

    private let vectors: [Vector] = [
        Vector(username: "test@example.com",
               password: "correct horse battery staple",
               protocolName: "s2k_fo",
               iterations: 1000,
               saltHex: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
               ephemeralHex: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
               expectedAHex: "630acdff5d334462d92a29e0b7fa6e20020f3333292f6d3a640f1c7a76ad9d317531c57979952e5736c88db118d060dc" +
            "0539a812b9b0af3b4002380a9f28ae4a7c45a896542de05fbcf76a4e7e0739b9a55d5d6c7aba4f1e1b58729a79bc084d" +
            "5ff513eaec33ce978f5bad87e579b5a95fc773198e22697b2eadab9eb94f84cdcf1fe94ff09f88d4ca46e968bba443ff" +
            "71167571f19feb052869bd28d7dabf963b7fe399a1f70e7e08d00e1a3778ed1dddc3325dd09e05d31e774d1fd295c4ab" +
            "fbc613446232004d67cb03d6a034d2ce6ca0a544a0ff5b434b4b4267fa6c6d72acbbda2efc1ef1d1fe36d35382b089ab" +
            "e556862aec35b29d3d0cdf359a9cfed3",
               serverBHex: "33703f1819a037a1e74420198efab1d0852716fb21fb68b4eb3cfff2d8d59643f93c9c464fe418ee751fa0b877102673" +
            "8c690ad259abb7006b77999162c13da68fcc0dae09cd503445954c81bb6c5a22d27a52f765b23bc6d8151c625579f027" +
            "527d34b049f494970f0de06b50a1f849cbbb80f3d33b1120584c7d630add3bca985c651cd97e5a143e0a0236745c9f20" +
            "fb7e30616f90679c7e80ae57ae71920371a103830946b71c643a81ae80b04d52189c2d64d73558a97b12d2edf066496b" +
            "d5d9f66ff6758299b9fa00934a639a2bf87f661419ad34a625c23a4092b639ae6fe48475da982ce5346b55846da2b6d9" +
            "4a9cff1725e6234af280c5a44018570a",
               expectedM1Hex: "09de120fa66abc50ae841eb5ef4d7aa16dd3692856149b6a1d2eeaa57362bdcb",
               expectedM2Hex: "f5b9955e4ed7c34b619835c0bb9168f4dc25335d84316d601cb7a4353700222e",
               expectedKHex: "8056ec4f7498bb8ba75cae63db11453946106b430f72bb62d637afccc0d5f653"),
        Vector(username: "yuan.test@icloud.com",
               password: "P@ssw0rd-test-only",
               protocolName: "s2k",
               iterations: 2048,
               saltHex: "00112233445566778899aabbccddeeff",
               ephemeralHex: "9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f",
               expectedAHex: "0e4aef112ec18b55ce1cc71dffe6701d6be665a20bf357665261464a3a3f26fed7ed409b1e6eee66836065c0766874a1" +
            "361d07aeac07c2449035c8635c2af310d7b4e448500dfaa73cd44d7b9333b98f61c87a01c10ecac06321260ab29300a1" +
            "c17ed49604785685477cd74dc6918157fd04758e55e133bb709c7affac24eb56a0ddef6bb277cb7d90253ad5c315c146" +
            "fd24d3f1b8fc05537b8053ce9ff67862d51c6f0a352d5a164fabf3ef6151ac509f3a36dc7e1792610825c493babee53b" +
            "487ed095256701d8c937f80fbbcbfd023d4f413e031e8b373fa33a0f6b67b62f92fd337df1a49cf369a6a6572da79e9b" +
            "1d136052fbb5a42712f5ec4683e8dea8",
               serverBHex: "9aa293a22b4eb6919ec0f49fbaa50b7459ae23fd11dcbfaf64894aab50272f30bc9c65179fcb70be6bdd0c2d41756298" +
            "e309de8a6d1b8e4da3fd1518accb0fc8339ecc7604a2e202189d02ecca4b4fc1f3834875b773efc720ce66bcd1350049" +
            "240a4a3f6e273f1cf74d749867752c8e86aec54ea51904c928c2716845cf65ae272db4c52dec912c02b27f6933266402" +
            "560afa183172db41c39fdc4554f19b0435bb3f2350da0a6de18af2e81f40e217476433b3e21d20dcf3fee9e110bbe297" +
            "5acffab000152fa7af3f329130c1ac8324e7df400f717139e7e5f78d5b9d2232d769c01a8b35214c01e616e4d30b05ba" +
            "7ed9a7cabd26e32265b9daa8b42a0b1d",
               expectedM1Hex: "60e745b4fb75bd87abd2ce2353d8dd22a8bb4751dd455f55faf11961f6603426",
               expectedM2Hex: "bd3395c11ec2f1ae0250dd0044b18522215e3228e0c818003086951945f32d81",
               expectedKHex: "0711879c171d3bff5c496ccebbff4896f034065403275a88586cc157de216f50")
    ]

    func testSRPVectors() throws {
        for vector in vectors {
            try run(vector)
        }
    }

    private func run(_ vector: Vector) throws {
        guard let context = ls_srp_create() else {
            XCTFail("SRP 上下文创建失败（OpenSSL 未链接？）")
            return
        }
        defer { ls_srp_destroy(context) }

        let ephemeral = Self.data(fromHex: vector.ephemeralHex)
        var a2k = [UInt8](repeating: 0, count: 256)
        var a2kLength = 0
        let began = ephemeral.withUnsafeBytes { ephemeralBytes in
            a2k.withUnsafeMutableBufferPointer { buffer in
                ls_srp_begin_with_ephemeral(context,
                                            ephemeralBytes.bindMemory(to: UInt8.self).baseAddress,
                                            ephemeral.count,
                                            buffer.baseAddress,
                                            buffer.count,
                                            &a2kLength)
            }
        }
        XCTAssertEqual(began, 1, "begin_with_ephemeral 失败：\(vector.username)")
        XCTAssertEqual(Data(a2k.prefix(a2kLength)), Self.data(fromHex: vector.expectedAHex), "A 不匹配：\(vector.username)")

        let username = Data(vector.username.utf8)
        let password = Data(vector.password.utf8)
        let protocolName = Data(vector.protocolName.utf8)
        let salt = Self.data(fromHex: vector.saltHex)
        let serverB = Self.data(fromHex: vector.serverBHex)
        var m1 = [UInt8](repeating: 0, count: 32)
        let processed = username.withUnsafeBytes { usernameBytes in
            password.withUnsafeBytes { passwordBytes in
                protocolName.withUnsafeBytes { protocolBytes in
                    salt.withUnsafeBytes { saltBytes in
                        serverB.withUnsafeBytes { serverBytes in
                            m1.withUnsafeMutableBufferPointer { proof in
                                ls_srp_process_challenge(context,
                                                         usernameBytes.bindMemory(to: UInt8.self).baseAddress, username.count,
                                                         passwordBytes.bindMemory(to: UInt8.self).baseAddress, password.count,
                                                         protocolBytes.bindMemory(to: UInt8.self).baseAddress, protocolName.count,
                                                         saltBytes.bindMemory(to: UInt8.self).baseAddress, salt.count,
                                                         Int32(vector.iterations),
                                                         serverBytes.bindMemory(to: UInt8.self).baseAddress, serverB.count,
                                                         proof.baseAddress, proof.count)
                            }
                        }
                    }
                }
            }
        }
        XCTAssertEqual(processed, 1, "process_challenge 失败：\(vector.username)")
        XCTAssertEqual(Data(m1), Self.data(fromHex: vector.expectedM1Hex), "M1 不匹配：\(vector.username)")

        var key = [UInt8](repeating: 0, count: 32)
        XCTAssertEqual(ls_srp_session_key(context, &key, key.count), 1)
        XCTAssertEqual(Data(key), Self.data(fromHex: vector.expectedKHex), "K 不匹配：\(vector.username)")

        var expectedM2 = [UInt8](repeating: 0, count: 32)
        XCTAssertEqual(ls_srp_expected_m2(context, &expectedM2, expectedM2.count), 1)
        XCTAssertEqual(Data(expectedM2), Self.data(fromHex: vector.expectedM2Hex), "M2 不匹配：\(vector.username)")

        let m2 = Self.data(fromHex: vector.expectedM2Hex)
        let verified = m2.withUnsafeBytes { bytes in
            ls_srp_verify_m2(context, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
        }
        XCTAssertEqual(verified, 1, "verify_m2 失败：\(vector.username)")
    }

    private static func data(fromHex hex: String) -> Data {
        var data = Data()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            data.append(UInt8(hex[index..<next], radix: 16) ?? 0)
            index = next
        }
        return data
    }
}
