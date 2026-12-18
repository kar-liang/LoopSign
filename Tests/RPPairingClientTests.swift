import XCTest
import CryptoKit
@testable import LoopSign

/// 设备模拟器：实现 RPPairing 设备侧（握手、pair-verify、pair-setup、createListener），
/// 与客户端做完整协议对拍。设备 X25519/Ed25519 密钥固定，SRP 服务器用 C 测试钩子。
final class DeviceSimulatorStream: ByteStream {
    enum Mode {
        case pairVerify
        case pairVerifyReject
        case pairSetup
    }

    let mode: Mode
    private var incoming = Data()
    private var writeBuffer = Data()
    private var deviceSequence = 0
    private(set) var sawPairVerifyFailed = false
    var rejectFirstVerify = false
    private var verifyRejectedOnce = false
    private(set) var trace: [String] = []
    private(set) var sawCreateListenerKey: String?

    // 设备侧状态
    private let deviceX25519 = try! Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data((0x40...0x5F).map { UInt8($0) }))
    private let deviceEd25519 = try! Curve25519.Signing.PrivateKey(rawRepresentation: Data((0x60...0x7F).map { UInt8($0) }))
    private var sharedSecret: Data?
    private var srpServer: UnsafeMutableRawPointer?
    private var srpKey: Data?
    private var clientMaterial: (identifier: String, publicKey: Data)?

    init(mode: Mode) { self.mode = mode }

    deinit {
        if let srpServer { ls_ps_server_destroy(srpServer) }
    }

    func readExact(_ count: Int) async throws -> Data {
        guard incoming.count >= count else { throw ByteStreamError.closed }
        let chunk = Data(incoming.prefix(count))
        incoming.removeFirst(count)
        return chunk
    }

    func readSome(max: Int) async throws -> Data {
        guard !incoming.isEmpty else { throw ByteStreamError.closed }
        let chunk = Data(incoming.prefix(max))
        incoming.removeFirst(chunk.count)
        return chunk
    }

    func write(_ data: Data) async throws {
        writeBuffer.append(data)
        while let frame = extractFrame() {
            try handle(frame)
        }
    }

    func close() {}

    // MARK: - 帧处理

    private func extractFrame() -> [String: Any]? {
        // Data.removeFirst 会推进 startIndex：下标必须相对 startIndex 取，消费后重定基，
        // 否则第二帧起 writeBuffer[9] 越界崩溃（CI #43 实测）。
        let base = writeBuffer.startIndex
        guard writeBuffer.count >= 11 else { return nil }
        let length = Int(writeBuffer[base + 9]) << 8 | Int(writeBuffer[base + 10])
        guard writeBuffer.count >= 11 + length else { return nil }
        let json = Data(writeBuffer[(base + 11)..<(base + 11 + length)])
        writeBuffer.removeFirst(11 + length)
        writeBuffer = Data(writeBuffer)
        return try? JSONSerialization.jsonObject(with: json) as? [String: Any]
    }

    private func enqueuePlain(_ payload: [String: Any]) throws {
        let envelope: [String: Any] = [
            "message": ["plain": ["_0": payload]],
            "originatedBy": "device",
            "sequenceNumber": deviceSequence,
        ]
        deviceSequence += 1
        incoming.append(try RPPairingEnvelope.frame(envelope: envelope))
    }

    private func enqueuePairingData(_ tlv: Data) throws {
        try enqueuePlain(["event": ["_0": ["pairingData": ["_0": [
            "data": tlv.base64EncodedString(),
        ]]]]])
    }

    private func handle(_ envelope: [String: Any]) throws {
        trace.append("frame: \(envelope.keys.sorted())")
        if let ciphertext = RPPairingEnvelope.encryptedCiphertext(from: envelope) {
            try handleEncrypted(ciphertext)
            return
        }
        guard let payload = RPPairingEnvelope.plainPayload(from: envelope) else { return }
        if let request = payload["request"] as? [String: Any],
           let zero = request["_0"] as? [String: Any],
           zero["handshake"] != nil {
            try enqueuePlain(["response": ["_1": ["handshake": ["_0": ["wireProtocolVersion": 19]]]]])
            return
        }
        guard let event = payload["event"] as? [String: Any],
              let event0 = event["_0"] as? [String: Any] else { return }
        if event0["pairVerifyFailed"] != nil {
            sawPairVerifyFailed = true
            return
        }
        guard let pairingData = event0["pairingData"] as? [String: Any],
              let inner = pairingData["_0"] as? [String: Any],
              let base64 = inner["data"] as? String,
              let tlv = Data(base64Encoded: base64),
              let kind = inner["kind"] as? String else { return }
        switch kind {
        case "verifyManualPairing":
            try handlePairVerify(tlv)
        case "setupManualPairing":
            try handlePairSetup(tlv)
        default:
            break
        }
    }

    private func handlePairVerify(_ tlv: Data) throws {
        if rejectFirstVerify, !verifyRejectedOnce {
            verifyRejectedOnce = true
            try enqueuePairingData(TLV8.encode([(.state, Data([0x02])), (.error, Data([0x01]))]))
            return
        }
        let items = try TLV8.decode(tlv)
        let state = TLV8.value(items, tag: .state)?.first
        if state == 0x01 {
            if mode == .pairVerifyReject {
                try enqueuePairingData(TLV8.encode([(.state, Data([0x02])), (.error, Data([0x02]))]))
                return
            }
            guard let hostPublic = TLV8.value(items, tag: .publicKey) else { return }
            let hostKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: hostPublic)
            let shared = try deviceX25519.sharedSecretFromKeyAgreement(with: hostKey)
            sharedSecret = shared.withUnsafeBytes { Data($0) }
            try enqueuePairingData(TLV8.encode([
                (.state, Data([0x02])),
                (.publicKey, deviceX25519.publicKey.rawRepresentation),
            ]))
        } else if state == 0x03 {
            guard let sharedSecret,
                  let encrypted = TLV8.value(items, tag: .encryptedData) else { return }
            let pairVerifyKey = PairVerifyCrypto.pairVerifyKey(sharedSecret: sharedSecret)
            let plaintext = try PairVerifyCrypto.chachaDecrypt(
                key: pairVerifyKey, nonce: PairVerifyCrypto.pvNonce("PV-Msg03"), ciphertext: encrypted)
            let sub = try TLV8.decode(plaintext)
            guard let identifier = TLV8.value(sub, tag: .identifier),
                  let signature = TLV8.value(sub, tag: .signature) else { return }
            clientMaterial = (String(decoding: identifier, as: UTF8.self), Data())
            _ = signature
            try enqueuePairingData(TLV8.encode([(.state, Data([0x04]))]))
        }
    }

    private func handlePairSetup(_ tlv: Data) throws {
        let items = try TLV8.decode(tlv)
        let state = TLV8.value(items, tag: .state)?.first
        if state == 0x01 {
            srpServer = ls_ps_server_create()
            let salt = Data((0xA0...0xAF).map { UInt8($0) })
            let pin = Data("123456".utf8)
            let b = Data((0x21...0x40).map { UInt8($0) })
            var bPub = Data(count: 384)
            var length = 0
            let ok: Int32 = salt.withUnsafeBytes { s in
                pin.withUnsafeBytes { p in
                    b.withUnsafeBytes { bb in
                        bPub.withUnsafeMutableBytes { out in
                            ls_ps_server_begin(srpServer,
                                               s.bindMemory(to: UInt8.self).baseAddress, salt.count,
                                               p.bindMemory(to: UInt8.self).baseAddress, pin.count,
                                               bb.bindMemory(to: UInt8.self).baseAddress, b.count,
                                               out.bindMemory(to: UInt8.self).baseAddress, 384, &length)
                        }
                    }
                }
            }
            guard ok == 1 else { return }
            try enqueuePairingData(TLV8.encode([
                (.state, Data([0x02])),
                (.salt, salt),
                (.publicKey, Data(bPub.prefix(length))),
            ]))
        } else if state == 0x03 {
            guard let srpServer,
                  let aPub = TLV8.value(items, tag: .publicKey),
                  let proof = TLV8.value(items, tag: .proof) else { return }
            var m2 = Data(count: 64)
            var key = Data(count: 64)
            let ok: Int32 = aPub.withUnsafeBytes { a in
                proof.withUnsafeBytes { m in
                    m2.withUnsafeMutableBytes { m2Out in
                        key.withUnsafeMutableBytes { keyOut in
                            ls_ps_server_verify(srpServer,
                                                a.bindMemory(to: UInt8.self).baseAddress, aPub.count,
                                                m.bindMemory(to: UInt8.self).baseAddress, proof.count,
                                                m2Out.bindMemory(to: UInt8.self).baseAddress,
                                                keyOut.bindMemory(to: UInt8.self).baseAddress)
                        }
                    }
                }
            }
            guard ok == 1 else {
                try enqueuePairingData(TLV8.encode([(.state, Data([0x04])), (.error, Data([0x02]))]))
                return
            }
            srpKey = key
            sharedSecret = key
            try enqueuePairingData(TLV8.encode([(.state, Data([0x04])), (.proof, m2)]))
        } else if state == 0x05 {
            guard let srpKey,
                  let encrypted = TLV8.value(items, tag: .encryptedData) else { return }
            let setupKey = hkdf(srpKey, salt: "Pair-Setup-Encrypt-Salt", info: "Pair-Setup-Encrypt-Info")
            let plaintext = try PairVerifyCrypto.chachaDecrypt(
                key: setupKey, nonce: PairVerifyCrypto.pvNonce("PS-Msg05"), ciphertext: encrypted)
            let sub = try TLV8.decode(plaintext)
            let identifier = TLV8.value(sub, tag: .identifier).map { String(decoding: $0, as: UTF8.self) } ?? ""
            let publicKey = TLV8.value(sub, tag: .publicKey) ?? Data()
            clientMaterial = (identifier, publicKey)

            let deviceIdentifier = "device-sim-0001"
            let accessorySalt = hkdf(srpKey, salt: "Pair-Setup-Accessory-Sign-Salt", info: "Pair-Setup-Accessory-Sign-Info")
            let signBuffer = accessorySalt + Data(deviceIdentifier.utf8) + deviceEd25519.publicKey.rawRepresentation
            let signature = try deviceEd25519.signature(for: signBuffer)
            let info: [String: Any] = [
                "altIRK": Data((0x00...0x0F).map { UInt8($0) }),
                "name": "Simulator iPhone",
                "model": "iPhone17,2",
            ]
            let record = TLV8.encode([
                (.identifier, Data(deviceIdentifier.utf8)),
                (.publicKey, deviceEd25519.publicKey.rawRepresentation),
                (.signature, signature),
                (.info, OPACK.encode(info)),
            ])
            let ciphertext = try PairVerifyCrypto.chachaEncrypt(
                key: setupKey, nonce: PairVerifyCrypto.pvNonce("PS-Msg06"), plaintext: record)
            try enqueuePairingData(TLV8.encode([(.state, Data([0x06])), (.encryptedData, ciphertext)]))
        }
    }

    private func handleEncrypted(_ ciphertext: Data) throws {
        guard let sharedSecret else { return }
        let keys = PairVerifyCrypto.mainKeys(sharedSecret: sharedSecret)
        let plaintext = try PairVerifyCrypto.decryptStream(ciphertext: ciphertext, key: keys.client, sequence: 0)
        let json = try JSONSerialization.jsonObject(with: plaintext) as? [String: Any]
        let request = (json?["request"] as? [String: Any])?["_0"] as? [String: Any]
        let createListener = request?["createListener"] as? [String: Any]
        sawCreateListenerKey = createListener?["key"] as? String
        let response: [String: Any] = ["response": ["_1": ["createListener": ["port": 54321]]]]
        let responseData = try JSONSerialization.data(withJSONObject: response)
        let responseCiphertext = try PairVerifyCrypto.encryptStream(plaintext: responseData, key: keys.server, sequence: 0)
        let envelope: [String: Any] = [
            "message": ["streamEncrypted": ["_0": responseCiphertext.base64EncodedString()]],
            "originatedBy": "device",
            "sequenceNumber": deviceSequence,
        ]
        deviceSequence += 1
        incoming.append(try RPPairingEnvelope.frame(envelope: envelope))
    }

    private func hkdf(_ ikm: Data, salt: String, info: String) -> Data {
        let key = HKDF<SHA512>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm),
                                         salt: Data(salt.utf8),
                                         info: Data(info.utf8),
                                         outputByteCount: 32)
        return key.withUnsafeBytes { Data($0) }
    }
}


/// 给异步流程加超时：超时抛错并带模拟器轨迹，避免挂起吞掉失败原因。
func withTimeout<T>(_ seconds: Double, trace: @escaping () -> String, _ operation: @escaping () async throws -> T) async throws -> T {
    try await withThrowingTaskGroup(of: T.self) { group in
        group.addTask { try await operation() }
        group.addTask {
            try await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            throw NSError(domain: "TestTimeout", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "超时 \(seconds)s；模拟器轨迹：\(trace())",
            ])
        }
        let result = try await group.next()!
        group.cancelAll()
        return result
    }
}

final class RPPairingClientTests: XCTestCase {
    func testPairVerifyAndCreateListener() async throws {
        let simulator = DeviceSimulatorStream(mode: .pairVerify)
        let client = RPPairingClient(stream: simulator)
        let port = try await withTimeout(15, trace: { simulator.trace.joined(separator: " | ") }) {
            try await client.handshake()
            let material = RpPairingMaterial.generate(sendingHost: "LoopSign")
            try await client.pairVerify(material: material)
            return try await client.createListener()
        }
        XCTAssertEqual(port, 54321)
        XCTAssertNotNil(simulator.sawCreateListenerKey)
        XCTAssertEqual(Data(base64Encoded: simulator.sawCreateListenerKey ?? ""), client.encryptionKey)
    }

    func testPairVerifyRejectedSendsFailedEvent() async throws {
        let simulator = DeviceSimulatorStream(mode: .pairVerifyReject)
        let client = RPPairingClient(stream: simulator)
        try await client.handshake()
        let material = RpPairingMaterial.generate(sendingHost: "LoopSign")
        do {
            try await client.pairVerify(material: material)
            XCTFail("应抛错")
        } catch {
            XCTAssertTrue(simulator.sawPairVerifyFailed)
        }
    }

    func testPairSetupThenCreateListener() async throws {
        let simulator = DeviceSimulatorStream(mode: .pairSetup)
        simulator.rejectFirstVerify = true
        let client = RPPairingClient(stream: simulator)
        let material = try await withTimeout(15, trace: { simulator.trace.joined(separator: " | ") }) {
            try await client.handshake()
            return try await client.pairSetup { "123456" }
        }
        XCTAssertEqual(material.identifier, RpPairingMaterial.uuidV3DNS(name: "LoopSign"))
        XCTAssertEqual(material.altIRK, Data((0x00...0x0F).map { UInt8($0) }))
        let port = try await client.createListener()
        XCTAssertEqual(port, 54321)
    }

    func testPairSetupWrongPinFails() async throws {
        let simulator = DeviceSimulatorStream(mode: .pairSetup)
        simulator.rejectFirstVerify = true
        let client = RPPairingClient(stream: simulator)
        try await client.handshake()
        do {
            _ = try await client.pairSetup { "000000" }
            XCTFail("错误配对码应失败")
        } catch {
            // SRP 服务器校验失败 → 设备回 Error → 客户端抛错
        }
    }
}
