import XCTest
@testable import LoopSign

final class UserspaceTCPTests: XCTestCase {
    private func data(hex: String) -> Data {
        var out = Data()
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let next = hex.index(idx, offsetBy: 2)
            out.append(UInt8(hex[idx..<next], radix: 16)!)
            idx = next
        }
        return out
    }

    func testChecksumVectors() throws {
        let src = try UserspaceTCP.parseIPv6("fde8:b3d7:ad99::2")
        let dst = try UserspaceTCP.parseIPv6("fde8:b3d7:ad99::1")
        let syn = UserspaceTCP.buildSegment(source: src, dest: dst, segment: .init(
            sourcePort: 40000, destPort: 60944, seq: 1000, ack: 0,
            flags: .syn, window: 65534, options: Data([3, 3, 8]), payload: Data()))
        XCTAssertEqual(syn, data(hex: "9c40ee10000003e8000000006002fffe47ec000003030800"))
        let dat = UserspaceTCP.buildSegment(source: src, dest: dst, segment: .init(
            sourcePort: 40000, destPort: 60944, seq: 1001, ack: 5001,
            flags: [.psh, .ack], window: 65534, options: Data(), payload: Data("hello".utf8)))
        XCTAssertEqual(dat, data(hex: "9c40ee10000003e9000013895018fffe0b7c000068656c6c6f"))
    }

    func testIPv6ParseAndPacket() throws {
        let a = try UserspaceTCP.parseIPv6("fde8:b3d7:ad99::2")
        XCTAssertEqual(a.count, 16)
        XCTAssertEqual(a[a.startIndex], 0xfd)
        XCTAssertEqual(a[a.startIndex + 15], 2)
        let pkt = UserspaceTCP.ipv6Packet(source: a, dest: a, tcpSegment: Data([1, 2, 3, 4]))
        let parsed = UserspaceTCP.parseIPv6Header(pkt)
        XCTAssertEqual(parsed?.nextHeader, 6)
        XCTAssertEqual(parsed?.payload, Data([1, 2, 3, 4]))
        XCTAssertEqual(parsed?.total, 44)
        XCTAssertNil(UserspaceTCP.parseIPv6Header(Data(pkt.prefix(30))))
        XCTAssertThrowsError(try UserspaceTCP.parseIPv6("not-an-ip"))
    }

    func testOptionParsing() {
        XCTAssertEqual(UserspaceTCP.windowScale(fromOptions: Data([3, 3, 8, 0])), 8)
        XCTAssertEqual(UserspaceTCP.mss(fromOptions: Data([2, 4, 0x3E, 0x4C])), 15948)
        XCTAssertNil(UserspaceTCP.windowScale(fromOptions: Data([0, 0, 0, 0])))
    }

    // MARK: Fake peer end-to-end

    private final class PipeStream: ByteStream, @unchecked Sendable {
        private let lock = NSLock()
        private var buffer = Data()
        private var waiters: [(Int, CheckedContinuation<Data, Error>)] = []
        private var closedFlag = false
        weak var peer: PipeStream?

        func deliver(_ data: Data) {
            lock.lock()
            buffer.append(data)
            var resumes: [(CheckedContinuation<Data, Error>, Data)] = []
            while let first = waiters.first, !buffer.isEmpty {
                let out = Data(buffer.prefix(first.0))
                buffer.removeFirst(out.count)
                buffer = Data(buffer)
                waiters.removeFirst()
                resumes.append((first.1, out))
            }
            lock.unlock()
            for (c, d) in resumes { c.resume(returning: d) }
        }

        func readExact(_ count: Int) async throws -> Data {
            var out = Data()
            while out.count < count {
                let chunk = try await readSome(max: count - out.count)
                if chunk.isEmpty { throw UserspaceTCP.TCPError.transportClosed }
                out.append(chunk)
            }
            return out
        }

        func readSome(max: Int) async throws -> Data {
            try await withCheckedThrowingContinuation { cont in
                lock.lock()
                if closedFlag { lock.unlock(); cont.resume(throwing: UserspaceTCP.TCPError.transportClosed); return }
                if !buffer.isEmpty {
                    let out = Data(buffer.prefix(max))
                    buffer.removeFirst(out.count)
                    buffer = Data(buffer)
                    lock.unlock()
                    cont.resume(returning: out)
                    return
                }
                waiters.append((max, cont))
                lock.unlock()
            }
        }

        func write(_ data: Data) async throws { peer?.deliver(data) }
        func close() {
            lock.lock(); closedFlag = true
            let w = waiters; waiters.removeAll(); lock.unlock()
            for (_, c) in w { c.resume(throwing: UserspaceTCP.TCPError.transportClosed) }
        }
    }

    private final class FakePeer: @unchecked Sendable {
        let stream: PipeStream
        let myAddress: Data
        let clientAddress: Data
        var dropFirstData = false
        private var dropped = false
        private(set) var receivedData = Data()
        private var clientSeq: UInt32 = 0
        private var mySeq: UInt32 = 5000
        private var buffer = Data()
        private let lock = NSLock()

        init(stream: PipeStream, myAddress: Data, clientAddress: Data) {
            self.stream = stream
            self.myAddress = myAddress
            self.clientAddress = clientAddress
        }

        func run() async {
            while true {
                guard let chunk = try? await stream.readSome(max: 65536), !chunk.isEmpty else { return }
                lock.lock()
                buffer.append(chunk)
                var segs: [UserspaceTCP.Segment] = []
                while let parsed = UserspaceTCP.parseIPv6Header(buffer) {
                    buffer.removeFirst(parsed.total)
                    buffer = Data(buffer)
                    if let seg = UserspaceTCP.parseSegment(parsed.payload) { segs.append(seg) }
                }
                lock.unlock()
                for seg in segs { await handle(seg) }
            }
        }

        private func send(_ seg: UserspaceTCP.Segment) async {
            let data = UserspaceTCP.buildSegment(source: myAddress, dest: clientAddress, segment: seg)
            let pkt = UserspaceTCP.ipv6Packet(source: myAddress, dest: clientAddress, tcpSegment: data)
            try? await stream.write(pkt)
        }

        private func handle(_ seg: UserspaceTCP.Segment) async {
            if seg.flags.contains(.syn) {
                clientSeq = seg.seq &+ 1
                await send(.init(sourcePort: seg.destPort, destPort: seg.sourcePort,
                                 seq: mySeq, ack: clientSeq, flags: [.syn, .ack], window: 65534,
                                 options: Data([3, 3, 8, 1, 2, 4, 0x3E, 0x4C]), payload: Data()))
                mySeq = mySeq &+ 1
                return
            }
            if !seg.payload.isEmpty {
                if dropFirstData, !dropped {
                    dropped = true
                    return // swallow: client must retransmit
                }
                lock.lock()
                receivedData.append(seg.payload)
                lock.unlock()
                clientSeq = seg.seq &+ UInt32(seg.payload.count)
                let reply = Data("pong:".utf8) + seg.payload
                await send(.init(sourcePort: seg.destPort, destPort: seg.sourcePort,
                                 seq: mySeq, ack: clientSeq, flags: [.psh, .ack], window: 65534,
                                 options: Data(), payload: reply))
                mySeq = mySeq &+ UInt32(reply.count)
            }
        }
    }

    private func makeAdapter(dropFirst: Bool) throws -> (TunnelTCPAdapter, FakePeer) {
        let clientAddr = try UserspaceTCP.parseIPv6("fde8:b3d7:ad99::2")
        let serverAddr = try UserspaceTCP.parseIPv6("fde8:b3d7:ad99::1")
        let a = PipeStream(); let b = PipeStream()
        a.peer = b; b.peer = a
        let peer = FakePeer(stream: b, myAddress: serverAddr, clientAddress: clientAddr)
        peer.dropFirstData = dropFirst
        Task { await peer.run() }
        let adapter = TunnelTCPAdapter(stream: a, localAddress: clientAddr, remoteAddress: serverAddr, mtu: 16000)
        return (adapter, peer)
    }

    func testConnectAndEcho() async throws {
        let (adapter, peer) = try makeAdapter(dropFirst: false)
        let conn = try await adapter.connect(port: 60944)
        try await conn.write(Data("hello".utf8))
        let reply = try await conn.readExact(10)
        XCTAssertEqual(String(decoding: reply, as: UTF8.self), "pong:hello")
        XCTAssertEqual(peer.receivedData, Data("hello".utf8))
        conn.close()
        adapter.close()
    }

    func testRetransmitAfterDrop() async throws {
        let (adapter, _) = try makeAdapter(dropFirst: true)
        let conn = try await adapter.connect(port: 60944)
        try await conn.write(Data("retry-me".utf8))
        let reply = try await conn.readExact(13)
        XCTAssertEqual(String(decoding: reply, as: UTF8.self), "pong:retry-me")
        conn.close()
        adapter.close()
    }

    func testConnectTimeout() async throws {
        let clientAddr = try UserspaceTCP.parseIPv6("fde8:b3d7:ad99::2")
        let serverAddr = try UserspaceTCP.parseIPv6("fde8:b3d7:ad99::1")
        let a = PipeStream(); let b = PipeStream()
        a.peer = b; b.peer = a
        let adapter = TunnelTCPAdapter(stream: a, localAddress: clientAddr, remoteAddress: serverAddr, mtu: 16000)
        do {
            _ = try await adapter.connect(port: 60944)
            XCTFail("应超时")
        } catch {
            XCTAssertTrue(String(describing: error).contains("超时"), "实际：\(error)")
        }
        adapter.close()
    }
}
