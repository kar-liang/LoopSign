import XCTest
@testable import LoopSign

/// TLS-PSK 向量：Python 独立生成（m2/tls-psk-vectors.json），psk=00..1f，
/// client_random=20..3f，server_random=40..5f，IV=00..0f。
final class TLSPSKTests: XCTestCase {
    private func data(_ hex: String) -> Data {
        var bytes: [UInt8] = []
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            bytes.append(UInt8(hex[index..<next], radix: 16)!)
            index = next
        }
        return Data(bytes)
    }

    private var psk: Data { data("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f") }
    private var clientRandom: Data { data("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f") }
    private var serverRandom: Data { data("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f") }

    func testPremaster() {
        XCTAssertEqual(TLSPSK.pskPremaster(psk: psk), data("002000000000000000000000000000000000000000000000000000000000000000000020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
    }


    func testKeysAndFinished_aes256_sha384() {
        let suite = TLSPSK.Suite.aes256CbcSha384
        let master = TLSPSK.deriveMasterSecret(psk: psk, clientRandom: clientRandom, serverRandom: serverRandom, suite: suite)
        XCTAssertEqual(master, data("54b7e3060f632c07750b3900bd658737f2a844f1e8d2c031ee66349a497746a5f96169a847dac8539957a2fb30910b34"))
        let keys = TLSPSK.deriveKeyBlock(master: master, clientRandom: clientRandom, serverRandom: serverRandom, suite: suite)
        XCTAssertEqual(keys.clientMacKey, data("317065ee00dd66cfd71570b7561d5b855f07b815d6ed830cc76df8410dda7d4675a88c6d9d2389b25d5d09b5e64ca472"))
        XCTAssertEqual(keys.serverMacKey, data("a90ecee56cf21ea3a2594ad0b7eef229edafecdbcb9c417f66536275ea03522e45800e6f25cae7552ab964d3fdb080f9"))
        XCTAssertEqual(keys.clientWriteKey, data("ab9e8e9efa0a0b511c8da1dcabdac5bf5ca554949afecdd68ac10a53f0ae285e"))
        XCTAssertEqual(keys.serverWriteKey, data("b29bcbf0a23b14537aa2393120d633e0ed2cc5a6829838360c6b921190595794"))
        let vd = TLSPSK.finishedVerifyData(master: master, label: "client finished", transcript: data("0100002d0303202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f000400af008c0100020000260303404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f0000af000e000000100000020000"), suite: suite)
        XCTAssertEqual(TLSPSK.makeHandshake(type: 0x14, body: vd), data("1400000c37793de3645ad75dc035cc42"))
        let transcript2 = data("0100002d0303202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f000400af008c0100020000260303404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f0000af000e000000100000020000") + data("1400000c37793de3645ad75dc035cc42")
        XCTAssertEqual(TLSPSK.finishedVerifyData(master: master, label: "server finished", transcript: transcript2, suite: suite), data("fc0c907e56b287aa13086e2d"))
    }

    func testRecordVectors_aes256_sha384() throws {
        let suite = TLSPSK.Suite.aes256CbcSha384
        let master = TLSPSK.deriveMasterSecret(psk: psk, clientRandom: clientRandom, serverRandom: serverRandom, suite: suite)
        let keys = TLSPSK.deriveKeyBlock(master: master, clientRandom: clientRandom, serverRandom: serverRandom, suite: suite)
        let iv = data("000102030405060708090a0b0c0d0e0f")
        let encFin = try TLSPSK.encryptRecord(keys: keys, seq: 0, contentType: 0x16, plaintext: data("1400000c37793de3645ad75dc035cc42"), iv: iv)
        XCTAssertEqual(encFin, iv + data("ebd535a25e6682f9ecfee5aed5ab8d1cec1cebc6c14f4b248afa0548e7727bff768543221827187c3de7895a5510adba24df405f7c691896864dbfed1a438ada3d09aa65c49ac3683062211f62a60121"))
        let decFin = try TLSPSK.decryptRecord(keys: keys, isServer: false, seq: 0, contentType: 0x16, encrypted: encFin)
        XCTAssertEqual(decFin, data("1400000c37793de3645ad75dc035cc42"))
        let encApp = try TLSPSK.encryptRecord(keys: keys, seq: 1, contentType: 0x17, plaintext: data("434454756e6e656c2d746573742d7061796c6f6164"), iv: iv)
        XCTAssertEqual(encApp, iv + data("3e1b177792d6327a83133185acc5bb91d684136399abc87a864b276857bef668aa70a8438caed2ddce68ad83c8965afaa92d5c6c64e17fe9f4ed0a5611577d89c3dd68d37848e1230361377765d66e9a"))
        let decApp = try TLSPSK.decryptRecord(keys: keys, isServer: false, seq: 1, contentType: 0x17, encrypted: encApp)
        XCTAssertEqual(decApp, data("434454756e6e656c2d746573742d7061796c6f6164"))
        XCTAssertThrowsError(try TLSPSK.decryptRecord(keys: keys, isServer: false, seq: 2, contentType: 0x17, encrypted: encApp))
    }


    func testKeysAndFinished_aes128_sha() {
        let suite = TLSPSK.Suite.aes128CbcSha
        let master = TLSPSK.deriveMasterSecret(psk: psk, clientRandom: clientRandom, serverRandom: serverRandom, suite: suite)
        XCTAssertEqual(master, data("c9462a3bc6efe18e935b46c4ffc9c40c1e4ef24b08d9fdbeb25d099e096706ae122f939f23085580d0d6bc0d90bfccc5"))
        let keys = TLSPSK.deriveKeyBlock(master: master, clientRandom: clientRandom, serverRandom: serverRandom, suite: suite)
        XCTAssertEqual(keys.clientMacKey, data("702cc292b67590553bd9065a282ead49c131ba7b"))
        XCTAssertEqual(keys.serverMacKey, data("5ca2b0493254ac55e0b5d0e79d939b40ddbe9ae6"))
        XCTAssertEqual(keys.clientWriteKey, data("353635384920905bbb63257d948accab"))
        XCTAssertEqual(keys.serverWriteKey, data("5936ab5de03ccc12b29f43e2fb17986b"))
        let vd = TLSPSK.finishedVerifyData(master: master, label: "client finished", transcript: data("0100002d0303202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f000400af008c0100020000260303404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f0000af000e000000100000020000"), suite: suite)
        XCTAssertEqual(TLSPSK.makeHandshake(type: 0x14, body: vd), data("1400000cf88e3593197ae28b8b056c5d"))
        let transcript2 = data("0100002d0303202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f000400af008c0100020000260303404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f0000af000e000000100000020000") + data("1400000cf88e3593197ae28b8b056c5d")
        XCTAssertEqual(TLSPSK.finishedVerifyData(master: master, label: "server finished", transcript: transcript2, suite: suite), data("849963d6578489809d97ce45"))
    }

    func testRecordVectors_aes128_sha() throws {
        let suite = TLSPSK.Suite.aes128CbcSha
        let master = TLSPSK.deriveMasterSecret(psk: psk, clientRandom: clientRandom, serverRandom: serverRandom, suite: suite)
        let keys = TLSPSK.deriveKeyBlock(master: master, clientRandom: clientRandom, serverRandom: serverRandom, suite: suite)
        let iv = data("000102030405060708090a0b0c0d0e0f")
        let encFin = try TLSPSK.encryptRecord(keys: keys, seq: 0, contentType: 0x16, plaintext: data("1400000cf88e3593197ae28b8b056c5d"), iv: iv)
        XCTAssertEqual(encFin, iv + data("01dde0acce411b17db15e28ada00021e29ebc7e09717c01f1f927acef71ad1c8cfae4e37b0d44a3806f21f11df31a6df"))
        let decFin = try TLSPSK.decryptRecord(keys: keys, isServer: false, seq: 0, contentType: 0x16, encrypted: encFin)
        XCTAssertEqual(decFin, data("1400000cf88e3593197ae28b8b056c5d"))
        let encApp = try TLSPSK.encryptRecord(keys: keys, seq: 1, contentType: 0x17, plaintext: data("434454756e6e656c2d746573742d7061796c6f6164"), iv: iv)
        XCTAssertEqual(encApp, iv + data("825ed2c6118c77cf0e69b822bc2438c224dee52772ed32b3b96b5b61752cdd87a03c2f333662e825958e0916f53609c9"))
        let decApp = try TLSPSK.decryptRecord(keys: keys, isServer: false, seq: 1, contentType: 0x17, encrypted: encApp)
        XCTAssertEqual(decApp, data("434454756e6e656c2d746573742d7061796c6f6164"))
        XCTAssertThrowsError(try TLSPSK.decryptRecord(keys: keys, isServer: false, seq: 2, contentType: 0x17, encrypted: encApp))
    }


    func testClientHelloShape() {
        let ch = TLSPSK.clientHello(clientRandom: clientRandom)
        XCTAssertEqual(ch.count, 4 + 2 + 32 + 1 + 2 + 4 + 2)
        XCTAssertEqual(ch[0], 0x01)
        XCTAssertEqual(Data(ch[4..<6]), Data([0x03, 0x03]))
        XCTAssertEqual(Data(ch[6..<38]), clientRandom)
        XCTAssertEqual(Data(ch[41..<45]), Data([0x00, 0xAF, 0x00, 0x8C]))
    }

    func testCDTunnelHandshakeFrame() throws {
        let req = CDTunnel.handshakeRequest()
        XCTAssertEqual(Data(req.prefix(8)), Data("CDTunnel".utf8))
        let len = (Int(req[8]) << 8) | Int(req[9])
        XCTAssertEqual(len, req.count - 10)
        let json = String(decoding: req.dropFirst(10), as: UTF8.self)
        XCTAssertTrue(json.contains("clientHandshakeRequest"))
        XCTAssertTrue(json.contains("16000"))

        let responseJSON = "{\"clientParameters\":{\"address\":\"fd00::2\",\"netmask\":\"ffff:ffff:ffff:ffff::\",\"mtu\":1500},\"serverAddress\":\"fd00::1\",\"serverRSDPort\":12345}"
        var frame = Data("CDTunnel".utf8)
        var lenBE = UInt16(responseJSON.utf8.count).bigEndian
        withUnsafeBytes(of: &lenBE) { frame.append(contentsOf: $0) }
        frame.append(Data(responseJSON.utf8))
        let info = try CDTunnel.parseResponse(frame: frame)
        XCTAssertEqual(info.clientAddress, "fd00::2")
        XCTAssertEqual(info.serverAddress, "fd00::1")
        XCTAssertEqual(info.serverRSDPort, 12345)
        XCTAssertEqual(info.mtu, 1500)
        XCTAssertThrowsError(try CDTunnel.parseResponse(frame: Data("XXXXXXXX".utf8) + frame.dropFirst(8)))
    }

    func testCDTunnelDefaultsForMissingOptionalFields() throws {
        let responseJSON = "{\"clientParameters\":{\"address\":\"fd00::2\"},\"serverAddress\":\"fd00::1\"}"
        var frame = Data("CDTunnel".utf8)
        var lenBE = UInt16(responseJSON.utf8.count).bigEndian
        withUnsafeBytes(of: &lenBE) { frame.append(contentsOf: $0) }
        frame.append(Data(responseJSON.utf8))
        let info = try CDTunnel.parseResponse(frame: frame)
        XCTAssertEqual(info.serverRSDPort, 0)
        XCTAssertEqual(info.mtu, 1500)
    }

    func testHandshakeBufferFragmentation() {
        var buffer = TLSPSK.HandshakeMessageBuffer()
        let shd = TLSPSK.makeHandshake(type: 0x0E, body: Data())
        XCTAssertTrue(buffer.append(Data(shd.prefix(2))).isEmpty)
        let msgs = buffer.append(Data(shd.dropFirst(2)))
        XCTAssertEqual(msgs.count, 1)
        XCTAssertEqual(msgs.first?.type, 0x0E)
        let two = TLSPSK.makeHandshake(type: 0x02, body: Data([1, 2, 3])) + shd
        XCTAssertEqual(buffer.append(two).count, 2)
    }

    func testHandshakeTimeout() async {
        let (client, _) = PipeStream.pair()
        do {
            _ = try await TLSPSKStream.handshake(over: client, psk: psk, timeout: 0.3)
            XCTFail("服务端无响应时应超时")
        } catch let error as TLSPSK.TLSError {
            if case .handshakeTimeout = error {} else {
                XCTFail("错误类型不对：\(error)")
            }
        } catch {
            XCTFail("错误类型不对：\(error)")
        }
    }

    // MARK: - 假服务端全握手（ServerHelloDone 跨记录分片 + 应用数据往返）

    func testFullHandshakeWithFragmentedHelloDone() async throws {
        func readRecord(_ stream: ByteStream) async throws -> (UInt8, Data) {
            let header = try await stream.readExact(5)
            let len = (Int(header[3]) << 8) | Int(header[4])
            return (header[0], try await stream.readExact(len))
        }
        func serverEncrypt(keys: TLSPSK.KeyBlock, seq: UInt64, contentType: UInt8, plaintext: Data) throws -> Data {
            let mac = TLSPSK.computeMAC(macKey: keys.serverMacKey, seq: seq, contentType: contentType, data: plaintext, suite: keys.suite)
            var payload = plaintext
            payload.append(mac)
            let padLen = 16 - (payload.count % 16)
            payload.append(Data(repeating: UInt8(padLen - 1), count: padLen))
            let iv = Data((0x10...0x1F).map { UInt8($0) })
            return iv + (try TLSPSK.aesCBC(key: keys.serverWriteKey, iv: iv, data: payload, encrypt: true))
        }

        let (clientPipe, serverPipe) = PipeStream.pair()
        let pskCopy = psk
        let serverRandomCopy = serverRandom
        let serverTask = Task {
            let (_, chPayload) = try await readRecord(serverPipe)
            let clientRandom = Data(chPayload[6..<38])
            var transcript = chPayload
            let suite = TLSPSK.Suite.aes256CbcSha384
            var shBody = Data([0x03, 0x03])
            shBody.append(serverRandomCopy)
            shBody.append(0x00)
            shBody.append(contentsOf: suite.bytes)
            shBody.append(0x00)
            let sh = TLSPSK.makeHandshake(type: 0x02, body: shBody)
            let shd = TLSPSK.makeHandshake(type: 0x0E, body: Data())
            transcript.append(sh)
            transcript.append(shd)
            try await serverPipe.write(TLSPSK.makeRecord(contentType: 0x16, payload: sh))
            // ServerHelloDone 分成两条记录发，验证客户端跨记录累积
            try await serverPipe.write(TLSPSK.makeRecord(contentType: 0x16, payload: Data(shd.prefix(2))))
            try await serverPipe.write(TLSPSK.makeRecord(contentType: 0x16, payload: Data(shd.dropFirst(2))))

            let master = TLSPSK.deriveMasterSecret(psk: pskCopy, clientRandom: clientRandom, serverRandom: serverRandomCopy, suite: suite)
            let keys = TLSPSK.deriveKeyBlock(master: master, clientRandom: clientRandom, serverRandom: serverRandomCopy, suite: suite)

            let (_, ckePayload) = try await readRecord(serverPipe)
            transcript.append(ckePayload)
            let (ccsType, _) = try await readRecord(serverPipe)
            XCTAssertEqual(ccsType, 0x14)
            let (_, encFin) = try await readRecord(serverPipe)
            let clientFin = try TLSPSK.decryptRecord(keys: keys, isServer: false, seq: 0, contentType: 0x16, encrypted: encFin)
            let expectedVD = TLSPSK.finishedVerifyData(master: master, label: "client finished", transcript: transcript, suite: suite)
            XCTAssertEqual(clientFin, TLSPSK.makeHandshake(type: 0x14, body: expectedVD))
            transcript.append(clientFin)

            try await serverPipe.write(TLSPSK.makeRecord(contentType: 0x14, payload: Data([0x01])))
            let serverVD = TLSPSK.finishedVerifyData(master: master, label: "server finished", transcript: transcript, suite: suite)
            let serverFin = TLSPSK.makeHandshake(type: 0x14, body: serverVD)
            let encServerFin = try serverEncrypt(keys: keys, seq: 0, contentType: 0x16, plaintext: serverFin)
            try await serverPipe.write(TLSPSK.makeRecord(contentType: 0x16, payload: encServerFin))

            let (_, encPing) = try await readRecord(serverPipe)
            let ping = try TLSPSK.decryptRecord(keys: keys, isServer: false, seq: 1, contentType: 0x17, encrypted: encPing)
            XCTAssertEqual(String(decoding: ping, as: UTF8.self), "ping")
            let encPong = try serverEncrypt(keys: keys, seq: 1, contentType: 0x17, plaintext: Data("pong".utf8))
            try await serverPipe.write(TLSPSK.makeRecord(contentType: 0x17, payload: encPong))
        }

        let tls = try await TLSPSKStream.handshake(over: clientPipe, psk: psk, timeout: 5)
        XCTAssertTrue(tls.serverFinishedVerified)
        try await tls.write(Data("ping".utf8))
        let pong = try await tls.readExact(4)
        XCTAssertEqual(String(decoding: pong, as: UTF8.self), "pong")
        try await serverTask.value
    }
}
