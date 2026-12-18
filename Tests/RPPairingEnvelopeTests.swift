import XCTest
@testable import LoopSign

/// 内存字节流：回放预置字节，记录写出内容。
final class FakeByteStream: ByteStream {
    private var incoming: Data
    private(set) var written = Data()
    private(set) var closed = false

    init(incoming: Data = Data()) { self.incoming = incoming }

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

    func write(_ data: Data) async throws { written.append(data) }
    func close() { closed = true }
}

final class RPPairingEnvelopeTests: XCTestCase {
    func testPlainFrameRoundtrip() async throws {
        var envelope = RPPairingEnvelope()
        let frame = try envelope.framePlain(payload: RPPairingEnvelope.handshakePayload())
        XCTAssertEqual(frame.prefix(9), RPPairingEnvelope.magic)
        let length = Int(frame[9]) << 8 | Int(frame[10])
        XCTAssertEqual(length, frame.count - 11)

        let stream = FakeByteStream(incoming: frame)
        let parsed = try await RPPairingEnvelope.readEnvelope(from: stream)
        XCTAssertEqual(parsed["sequenceNumber"] as? Int, 0)
        XCTAssertEqual(parsed["originatedBy"] as? String, "host")
        let payload = RPPairingEnvelope.plainPayload(from: parsed)
        let request = payload?["request"] as? [String: Any]
        let handshake = ((request?["_0"] as? [String: Any])?["handshake"] as? [String: Any])?["_0"] as? [String: Any]
        XCTAssertEqual(handshake?["wireProtocolVersion"] as? Int, 19)
        let options = handshake?["hostOptions"] as? [String: Any]
        XCTAssertEqual(options?["attemptPairVerify"] as? Bool, true)
    }

    func testSequenceCounterIncrementsAcrossKinds() throws {
        var envelope = RPPairingEnvelope()
        _ = try envelope.framePlain(payload: ["a": 1])
        _ = try envelope.frameEncrypted(ciphertext: Data([1, 2, 3]))
        let third = try envelope.framePlain(payload: ["b": 2])
        let json = try JSONSerialization.jsonObject(with: third.dropFirst(11)) as? [String: Any]
        XCTAssertEqual(json?["sequenceNumber"] as? Int, 2)
        XCTAssertEqual(envelope.sequenceNumber, 3)
    }

    func testEncryptedFrameRoundtrip() async throws {
        var envelope = RPPairingEnvelope()
        let ciphertext = Data((0..<40).map { UInt8($0) })
        let frame = try envelope.frameEncrypted(ciphertext: ciphertext)
        let stream = FakeByteStream(incoming: frame)
        let parsed = try await RPPairingEnvelope.readEnvelope(from: stream)
        XCTAssertNil(RPPairingEnvelope.plainPayload(from: parsed))
        XCTAssertEqual(RPPairingEnvelope.encryptedCiphertext(from: parsed), ciphertext)
    }

    func testBadMagicThrows() async {
        let stream = FakeByteStream(incoming: Data("NotPairing".utf8) + Data([0, 2, 123, 125]))
        do {
            _ = try await RPPairingEnvelope.readEnvelope(from: stream)
            XCTFail("应抛 badMagic")
        } catch {
            XCTAssertEqual(error as? RPPairingEnvelope.EnvelopeError, .badMagic)
        }
    }

    func testPairingDataExtraction() throws {
        let tlv = Data([0x06, 0x01, 0x02])
        let payload = RPPairingEnvelope.pairingDataPayload(tlv: tlv, startNewSession: false)
        XCTAssertEqual(try RPPairingEnvelope.extractPairingData(from: payload), tlv)

        let rejected: [String: Any] = ["event": ["_0": ["pairingRejectedWithError": ["wrappedError": ["userInfo": ["NSLocalizedDescription": "不认识此配对"]]]]]]
        XCTAssertThrowsError(try RPPairingEnvelope.extractPairingData(from: rejected)) { error in
            XCTAssertEqual((error as? RPPairingRejectedError)?.detail, "不认识此配对")
        }
    }

    func testTwoFramesBackToBack() async throws {
        var envelope = RPPairingEnvelope()
        let first = try envelope.framePlain(payload: ["n": 1])
        let second = try envelope.framePlain(payload: ["n": 2])
        let stream = FakeByteStream(incoming: first + second)
        let one = try await RPPairingEnvelope.readEnvelope(from: stream)
        let two = try await RPPairingEnvelope.readEnvelope(from: stream)
        XCTAssertEqual(one["sequenceNumber"] as? Int, 0)
        XCTAssertEqual(two["sequenceNumber"] as? Int, 1)
    }
}
