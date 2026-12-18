import XCTest
@testable import LoopSign

/// 内存双向管道：一端 write，另一端 readExact 读到。
final class PipeStream: ByteStream, @unchecked Sendable {
    private let lock = NSLock()
    private var buffer = Data()
    private var waiters: [(id: UUID, count: Int, continuation: CheckedContinuation<Data, Error>)] = []
    private var closed = false
    weak var peer: PipeStream?

    static func pair() -> (PipeStream, PipeStream) {
        let a = PipeStream()
        let b = PipeStream()
        a.peer = b
        b.peer = a
        return (a, b)
    }

    func readExact(_ count: Int) async throws -> Data {
        let id = UUID()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                lock.lock()
                if buffer.count >= count {
                    let out = buffer.prefix(count)
                    buffer.removeFirst(count)
                    buffer = Data(buffer)
                    lock.unlock()
                    continuation.resume(returning: Data(out))
                } else if closed {
                    lock.unlock()
                    continuation.resume(throwing: ByteStreamError.closed)
                } else {
                    waiters.append((id, count, continuation))
                    lock.unlock()
                }
            }
        } onCancel: {
            lock.lock()
            let pending = waiters.filter { $0.id == id }
            waiters.removeAll { $0.id == id }
            lock.unlock()
            for waiter in pending { waiter.continuation.resume(throwing: CancellationError()) }
        }
    }

    func readSome(max: Int) async throws -> Data {
        try await readExact(1)
    }

    func write(_ data: Data) async throws {
        peer?.deliver(data)
    }

    private func deliver(_ data: Data) {
        lock.lock()
        buffer.append(data)
        var ready: [(CheckedContinuation<Data, Error>, Data)] = []
        waiters = waiters.filter { waiter in
            if buffer.count >= waiter.count {
                let out = buffer.prefix(waiter.count)
                buffer.removeFirst(waiter.count)
                buffer = Data(buffer)
                ready.append((waiter.continuation, Data(out)))
                return false
            }
            return true
        }
        lock.unlock()
        for (continuation, out) in ready { continuation.resume(returning: out) }
    }

    func close() {
        lock.lock()
        let alreadyClosed = closed
        closed = true
        let pending = waiters
        waiters = []
        lock.unlock()
        for waiter in pending { waiter.continuation.resume(throwing: ByteStreamError.closed) }
        if !alreadyClosed { peer?.close() }
    }
}

final class PairableHostTests: XCTestCase {
    func testSipHashAuthTagVector() {
        // idevice peer_device 测试向量
        let altIRK = Data(base64Encoded: "Mgp6ZGPzXM2ku9br46vsiw==")!
        let tag = SipHash24.authTag(altIRK: altIRK, identifier: "2BE6E510-0325-4365-923E-B14C6F57DB3A")
        XCTAssertEqual(tag.base64EncodedString(), "kXjlTr2l")
    }

    /// 设备角色模拟：握手 → M1 → SRP → M3 → M5 → 校验 M6 里的主机身份。
    func testResponderPairingEndToEnd() async throws {
        try await withTimeout(seconds: 30) { try await self.responderEndToEnd() }
    }

    private func responderEndToEnd() async throws {
        let (hostEnd, deviceEnd) = PipeStream.pair()
        let host = PairableHost()
        let material = RpPairingMaterial.generate(sendingHost: "LoopSign")
        let pinBox = PinBox()
        let responderTask = Task {
            defer { hostEnd.close() }
            return try await host.runResponder(stream: hostEnd, material: material) { pin in
                pinBox.set(pin)
            }
        }

        var envelope = RPPairingEnvelope()
        // 设备发起握手（attemptPairVerify=false）
        let handshake: [String: Any] = ["request": ["_0": ["handshake": ["_0": [
            "hostOptions": ["attemptPairVerify": false],
            "wireProtocolVersion": 26,
        ]]]]]
        try await deviceEnd.write(envelope.framePlain(payload: handshake))
        let handshakeResponse = try await RPPairingEnvelope.readEnvelope(from: deviceEnd)
        let responsePayload = try XCTUnwrap(RPPairingEnvelope.plainPayload(from: handshakeResponse))
        let response = try XCTUnwrap(responsePayload["response"] as? [String: Any])
        let one = try XCTUnwrap(response["_1"] as? [String: Any])
        let hs = try XCTUnwrap(one["handshake"] as? [String: Any])
        let inner = try XCTUnwrap(hs["_0"] as? [String: Any])
        let deviceOptions = try XCTUnwrap(inner["deviceOptions"] as? [String: Any])
        XCTAssertEqual(deviceOptions["allowsPairSetup"] as? Bool, true)

        func sendTLV(_ tlv: Data) async throws {
            let payload: [String: Any] = ["event": ["_0": ["pairingData": ["_0": [
                "data": tlv.base64EncodedString(),
                "startNewSession": true,
                "kind": "setupManualPairing",
                "sendingHost": "iPhone",
            ]]]]]
            try await deviceEnd.write(envelope.framePlain(payload: payload))
        }
        func recvTLV() async throws -> Data {
            let env = try await RPPairingEnvelope.readEnvelope(from: deviceEnd)
            let payload = try XCTUnwrap(RPPairingEnvelope.plainPayload(from: env))
            let event = try XCTUnwrap(payload["event"] as? [String: Any])
            let zero = try XCTUnwrap(event["_0"] as? [String: Any])
            let pairingData = try XCTUnwrap(zero["pairingData"] as? [String: Any])
            let inner = try XCTUnwrap(pairingData["_0"] as? [String: Any])
            return try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(inner["data"] as? String)))
        }

        print("trace: send M1")
        try await sendTLV(PairSetupCrypto.buildM1())
        print("trace: recv M2")
        let m2 = try await recvTLV()
        print("trace: M2 received")
        let (salt, publicKeyB) = try PairSetupCrypto.parseM2(m2)
        print("trace: wait pin")
        let pin = try await pinBox.wait()
        print("trace: pin ready, SRP process")
        let session = try XCTUnwrap(PairSetupCrypto.SRPSession())
        let publicKeyA = try session.begin()
        let (proof, sessionKey) = try session.process(salt: salt, serverPublicKey: publicKeyB, pin: pin)
        print("trace: send M3")
        try await sendTLV(PairSetupCrypto.buildM3(publicKeyA: publicKeyA, proof: proof))
        print("trace: recv M4")
        let m4 = try await recvTLV()
        try session.verifyServerProof(PairSetupCrypto.parseM4(m4))

        let deviceMaterial = RpPairingMaterial.generate(sendingHost: "iPhone")
        print("trace: send M5")
        try await sendTLV(PairSetupCrypto.buildM5(material: deviceMaterial, sessionKey: sessionKey, sendingHost: "iPhone"))
        print("trace: recv M6")
        let m6 = try await recvTLV()
        let record = try PairSetupCrypto.parseM6(m6, sessionKey: sessionKey)
        XCTAssertEqual(record.identifier, material.identifier)
        XCTAssertEqual(record.publicKey, material.publicKey)
        XCTAssertEqual(record.altIRK, PairableHost.hostAltIRK)

        let peer = try await responderTask.value
        XCTAssertEqual(peer.identifier, deviceMaterial.identifier)
        XCTAssertNotNil(peer.altIRK)
    }

    /// 配对码错误时 responder 回 M4 Error 并抛错。
    func testResponderRejectsWrongPin() async throws {
        try await withTimeout(seconds: 30) { try await self.responderWrongPin() }
    }

    private func responderWrongPin() async throws {
        let (hostEnd, deviceEnd) = PipeStream.pair()
        let host = PairableHost()
        let material = RpPairingMaterial.generate(sendingHost: "LoopSign")
        let pinBox = PinBox()
        let responderTask = Task {
            defer { hostEnd.close() }
            return try await host.runResponder(stream: hostEnd, material: material) { pin in
                pinBox.set(pin)
            }
        }

        var envelope = RPPairingEnvelope()
        let handshake: [String: Any] = ["request": ["_0": ["handshake": ["_0": [
            "hostOptions": ["attemptPairVerify": false],
            "wireProtocolVersion": 26,
        ]]]]]
        try await deviceEnd.write(envelope.framePlain(payload: handshake))
        _ = try await RPPairingEnvelope.readEnvelope(from: deviceEnd)

        func sendTLV(_ tlv: Data) async throws {
            let payload: [String: Any] = ["event": ["_0": ["pairingData": ["_0": [
                "data": tlv.base64EncodedString(),
                "startNewSession": true,
                "kind": "setupManualPairing",
            ]]]]]
            try await deviceEnd.write(envelope.framePlain(payload: payload))
        }
        func recvTLV() async throws -> Data {
            let env = try await RPPairingEnvelope.readEnvelope(from: deviceEnd)
            let payload = try XCTUnwrap(RPPairingEnvelope.plainPayload(from: env))
            let event = try XCTUnwrap(payload["event"] as? [String: Any])
            let zero = try XCTUnwrap(event["_0"] as? [String: Any])
            let pairingData = try XCTUnwrap(zero["pairingData"] as? [String: Any])
            let inner = try XCTUnwrap(pairingData["_0"] as? [String: Any])
            return try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(inner["data"] as? String)))
        }

        try await sendTLV(PairSetupCrypto.buildM1())
        let m2 = try await recvTLV()
        let (salt, publicKeyB) = try PairSetupCrypto.parseM2(m2)
        let session = try XCTUnwrap(PairSetupCrypto.SRPSession())
        let publicKeyA = try session.begin()
        let actualPin = try await pinBox.wait()
        let wrongPin = actualPin == "999999" ? "000000" : "999999"
        let (proof, _) = try session.process(salt: salt, serverPublicKey: publicKeyB, pin: wrongPin)
        try await sendTLV(PairSetupCrypto.buildM3(publicKeyA: publicKeyA, proof: proof))
        let m4 = try await recvTLV()
        XCTAssertThrowsError(try PairSetupCrypto.parseM4(m4))
        do {
            _ = try await responderTask.value
            XCTFail("responder 应因配对码错误抛错")
        } catch {
            // expected
        }
    }
}

/// 测试超时：真竞速，超时即失败，不等待挂住的操作结束。
func withTimeout(seconds: TimeInterval, operation: @escaping @Sendable () async throws -> Void) async throws {
    let gate = ResumeGate()
    let operationTask = Task { try await operation() }
    try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
        Task {
            do {
                try await operationTask.value
                gate.resume(continuation, with: .success(()))
            } catch {
                gate.resume(continuation, with: .failure(error))
            }
        }
        Task {
            try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            if gate.resume(continuation, with: .failure(ByteStreamError.timeout)) {
                operationTask.cancel()
            }
        }
    }
}

/// 测试用配对码传递盒。
final class PinBox: @unchecked Sendable {
    private let lock = NSLock()
    private var pin: String?
    private var continuation: CheckedContinuation<String, Error>?

    func set(_ pin: String) {
        lock.lock()
        self.pin = pin
        let pending = continuation
        continuation = nil
        lock.unlock()
        pending?.resume(returning: pin)
    }

    func wait() async throws -> String {
        try await withCheckedThrowingContinuation { continuation in
            lock.lock()
            if let pin {
                lock.unlock()
                continuation.resume(returning: pin)
            } else {
                self.continuation = continuation
                lock.unlock()
            }
        }
    }
}
