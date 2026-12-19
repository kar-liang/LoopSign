import Foundation

// Userspace TCP over CDTunnel raw IPv6 packets (M2d).
// Semantics follow jktcp: SYN with window-scale 8, window 65534, stop-and-wait
// style retransmission (RTO 200ms doubling, 5 attempts), in-order delivery,
// duplicates re-ACKed, out-of-order dropped, keep-alive probes answered.

enum UserspaceTCP {

    enum TCPError: Error, CustomStringConvertible {
        case connectTimeout
        case connectionReset
        case connectionClosed
        case retransmitExhausted
        case invalidAddress(String)
        case transportClosed

        var description: String {
            switch self {
            case .connectTimeout: return "TCP 连接超时（SYN 无响应）"
            case .connectionReset: return "TCP 连接被重置（RST）"
            case .connectionClosed: return "TCP 连接已关闭"
            case .retransmitExhausted: return "TCP 重传次数耗尽"
            case .invalidAddress(let a): return "IPv6 地址无效：\(a)"
            case .transportClosed: return "隧道传输已关闭"
            }
        }
    }

    struct Flags: OptionSet {
        let rawValue: UInt8
        static let fin = Flags(rawValue: 0x01)
        static let syn = Flags(rawValue: 0x02)
        static let rst = Flags(rawValue: 0x04)
        static let psh = Flags(rawValue: 0x08)
        static let ack = Flags(rawValue: 0x10)
    }

    struct Segment {
        var sourcePort: UInt16
        var destPort: UInt16
        var seq: UInt32
        var ack: UInt32
        var flags: Flags
        var window: UInt16
        var options: Data
        var payload: Data
    }

    static let advertisedWindow: UInt16 = 65534
    static let ourWindowScale: UInt8 = 8

    // MARK: - IPv6 address

    static func parseIPv6(_ string: String) throws -> Data {
        var s = string
        if s.hasPrefix("[") && s.hasSuffix("]") { s = String(s.dropFirst().dropLast()) }
        let halves = s.components(separatedBy: "::")
        guard halves.count <= 2 else { throw TCPError.invalidAddress(string) }
        func groups(_ part: String) throws -> [UInt16] {
            if part.isEmpty { return [] }
            return try part.split(separator: ":").map {
                guard let v = UInt16($0, radix: 16) else { throw TCPError.invalidAddress(string) }
                return v
            }
        }
        let head = try groups(halves[0])
        let tail = halves.count == 2 ? try groups(halves[1]) : []
        let zeros = 8 - head.count - tail.count
        guard zeros >= 0, halves.count == 2 || zeros == 0 else { throw TCPError.invalidAddress(string) }
        var out = Data()
        for g in head + Array(repeating: 0, count: zeros) + tail {
            out.append(UInt8(g >> 8)); out.append(UInt8(g & 0xFF))
        }
        guard out.count == 16 else { throw TCPError.invalidAddress(string) }
        return out
    }

    // MARK: - IPv6 packet

    static func ipv6Packet(source: Data, dest: Data, tcpSegment: Data) -> Data {
        var pkt = Data()
        pkt.append(contentsOf: [0x60, 0, 0, 0])
        pkt.append(UInt8((tcpSegment.count >> 8) & 0xFF)); pkt.append(UInt8(tcpSegment.count & 0xFF))
        pkt.append(6)   // next header TCP
        pkt.append(255) // hop limit
        pkt.append(source)
        pkt.append(dest)
        pkt.append(tcpSegment)
        return pkt
    }

    /// Returns (nextHeader, payload, totalLength) or nil when more bytes are needed.
    static func parseIPv6Header(_ buffer: Data) -> (nextHeader: UInt8, payload: Data, total: Int)? {
        guard buffer.count >= 40 else { return nil }
        let base = buffer.startIndex
        guard buffer[base] >> 4 == 6 else { return nil }
        let payloadLen = Int(buffer[base + 4]) << 8 | Int(buffer[base + 5])
        let total = 40 + payloadLen
        guard buffer.count >= total else { return nil }
        return (buffer[base + 6], Data(buffer[(base + 40)..<(base + total)]), total)
    }

    // MARK: - TCP segment codec

    static func checksum(source: Data, dest: Data, segment: Data) -> UInt16 {
        var pseudo = Data()
        pseudo.append(source); pseudo.append(dest)
        pseudo.append(contentsOf: [0, 0, UInt8((segment.count >> 8) & 0xFF), UInt8(segment.count & 0xFF)])
        pseudo.append(contentsOf: [0, 0, 0, 6])
        var data = pseudo + segment
        if data.count % 2 == 1 { data.append(0) }
        var sum: UInt32 = 0
        var i = data.startIndex
        while i < data.endIndex {
            sum += UInt32(data[i]) << 8 | UInt32(data[i + 1])
            i += 2
        }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        return ~UInt16(truncatingIfNeeded: sum)
    }

    static func buildSegment(source: Data, dest: Data, segment: Segment) -> Data {
        var options = segment.options
        while options.count % 4 != 0 { options.append(0) }
        let offsetWords = 5 + options.count / 4
        var seg = Data()
        func u16(_ v: UInt16) { seg.append(UInt8(v >> 8)); seg.append(UInt8(v & 0xFF)) }
        func u32(_ v: UInt32) { seg.append(UInt8(v >> 24)); seg.append(UInt8((v >> 16) & 0xFF)); seg.append(UInt8((v >> 8) & 0xFF)); seg.append(UInt8(v & 0xFF)) }
        u16(segment.sourcePort); u16(segment.destPort)
        u32(segment.seq); u32(segment.ack)
        seg.append(UInt8(offsetWords << 4)); seg.append(segment.flags.rawValue)
        u16(segment.window); u16(0); u16(0)
        seg.append(options)
        seg.append(segment.payload)
        let c = checksum(source: source, dest: dest, segment: seg)
        seg[seg.startIndex + 16] = UInt8(c >> 8)
        seg[seg.startIndex + 17] = UInt8(c & 0xFF)
        return seg
    }

    static func parseSegment(_ data: Data) -> Segment? {
        guard data.count >= 20 else { return nil }
        let b = data.startIndex
        func u16(_ o: Int) -> UInt16 { UInt16(data[b + o]) << 8 | UInt16(data[b + o + 1]) }
        func u32(_ o: Int) -> UInt32 { UInt32(data[b + o]) << 24 | UInt32(data[b + o + 1]) << 16 | UInt32(data[b + o + 2]) << 8 | UInt32(data[b + o + 3]) }
        let headerLen = Int(data[b + 12] >> 4) * 4
        guard headerLen >= 20, data.count >= headerLen else { return nil }
        return Segment(
            sourcePort: u16(0), destPort: u16(2), seq: u32(4), ack: u32(8),
            flags: Flags(rawValue: data[b + 13] & 0x3F), window: u16(14),
            options: Data(data[(b + 20)..<(b + headerLen)]),
            payload: Data(data[(b + headerLen)..<data.endIndex])
        )
    }

    static func windowScale(fromOptions options: Data) -> UInt8? {
        var i = options.startIndex
        while i < options.endIndex {
            let kind = options[i]
            if kind == 0 { return nil }
            if kind == 1 { i += 1; continue }
            guard i + 1 < options.endIndex else { return nil }
            let len = Int(options[i + 1])
            guard len >= 2, i + len <= options.endIndex else { return nil }
            if kind == 3, len == 3 { return options[i + 2] }
            i += len
        }
        return nil
    }

    static func mss(fromOptions options: Data) -> Int? {
        var i = options.startIndex
        while i < options.endIndex {
            let kind = options[i]
            if kind == 0 { return nil }
            if kind == 1 { i += 1; continue }
            guard i + 1 < options.endIndex else { return nil }
            let len = Int(options[i + 1])
            guard len >= 2, i + len <= options.endIndex else { return nil }
            if kind == 2, len == 4 { return Int(options[i + 2]) << 8 | Int(options[i + 3]) }
            i += len
        }
        return nil
    }

    static func seqLess(_ a: UInt32, _ b: UInt32) -> Bool { Int32(bitPattern: b &- a) > 0 }
    static func seqLessOrEqual(_ a: UInt32, _ b: UInt32) -> Bool { Int32(bitPattern: b &- a) >= 0 }
}

// MARK: - Adapter (packet pump + connection registry)

final class TunnelTCPAdapter: @unchecked Sendable {
    private let stream: ByteStream
    private let localAddress: Data
    private let remoteAddress: Data
    private let mss: Int
    private let lock = NSLock()
    private var connections: [UInt16: TunnelTCPConnection] = [:]
    private var packetBuffer = Data()
    private var pumpTask: Task<Void, Never>?
    private var closed = false

    init(stream: ByteStream, localAddress: Data, remoteAddress: Data, mtu: Int) {
        self.stream = stream
        self.localAddress = localAddress
        self.remoteAddress = remoteAddress
        self.mss = max(536, mtu - 60)
    }

    func start() {
        lock.lock()
        guard pumpTask == nil else { lock.unlock(); return }
        lock.unlock()
        pumpTask = Task { [weak self] in await self?.pumpLoop() }
    }

    func connect(port: UInt16) async throws -> TunnelTCPConnection {
        start()
        // 本地端口必须唯一：撞号会让注册表里先建的连接被覆盖、收不到包。
        lock.lock()
        var conn = TunnelTCPConnection(adapter: self, remotePort: port, mss: mss)
        while connections[conn.localPort] != nil {
            conn = TunnelTCPConnection(adapter: self, remotePort: port, mss: mss)
        }
        connections[conn.localPort] = conn
        lock.unlock()
        try await conn.open()
        return conn
    }

    func unregister(localPort: UInt16) {
        lock.lock()
        connections[localPort] = nil
        lock.unlock()
    }

    func send(segment: UserspaceTCP.Segment) async throws {
        let segData = UserspaceTCP.buildSegment(source: localAddress, dest: remoteAddress, segment: segment)
        let packet = UserspaceTCP.ipv6Packet(source: localAddress, dest: remoteAddress, tcpSegment: segData)
        try await stream.write(packet)
    }

    func close() {
        lock.lock()
        closed = true
        let conns = Array(connections.values)
        connections.removeAll()
        lock.unlock()
        pumpTask?.cancel()
        for c in conns { c.transportFailed(UserspaceTCP.TCPError.transportClosed) }
        stream.close()
    }

    private func pumpLoop() async {
        while true {
            lock.lock(); let isClosed = closed; lock.unlock()
            if isClosed { return }
            do {
                let chunk = try await stream.readSome(max: 65536)
                if chunk.isEmpty { throw UserspaceTCP.TCPError.transportClosed }
                lock.lock()
                packetBuffer.append(chunk)
                var segments: [UserspaceTCP.Segment] = []
                while let parsed = UserspaceTCP.parseIPv6Header(packetBuffer) {
                    packetBuffer.removeFirst(parsed.total)
                    packetBuffer = Data(packetBuffer) // rebase startIndex
                    if parsed.nextHeader == 6, let seg = UserspaceTCP.parseSegment(parsed.payload) {
                        segments.append(seg)
                    }
                }
                let targets = segments.compactMap { seg -> (TunnelTCPConnection, UserspaceTCP.Segment)? in
                    guard let c = connections[seg.destPort] else { return nil }
                    return (c, seg)
                }
                lock.unlock()
                for (conn, seg) in targets { await conn.handle(seg) }
            } catch {
                lock.lock()
                let conns = Array(connections.values)
                lock.unlock()
                for c in conns { c.transportFailed(error) }
                return
            }
        }
    }
}

// MARK: - Connection (ByteStream)

final class TunnelTCPConnection: ByteStream, @unchecked Sendable {
    let localPort: UInt16
    private let adapter: TunnelTCPAdapter
    private let remotePort: UInt16
    private let lock = NSLock()

    private enum State { case waitingSynAck, connected, closed }
    private var state: State = .waitingSynAck
    private var seq: UInt32
    private var ack: UInt32 = 0
    private var peerWindow: UInt32 = 0
    private var peerWScale: UInt8 = 0
    private var effectiveMSS: Int
    private var readBuffer = Data()
    private var readWaiters: [(id: UUID, count: Int, exact: Bool, cont: CheckedContinuation<Data, Error>)] = []
    private var writeQueue = Data()
    private struct Unacked { var seq: UInt32; var data: Data; var sentAt: Date; var retries: Int }
    private var unacked: [Unacked] = []
    private var bytesInFlight: Int { unacked.reduce(0) { $0 + $1.data.count } }
    private var failure: Error?
    private var sawEOF = false
    private var connectCont: CheckedContinuation<Void, Error>?
    private var timerTask: Task<Void, Never>?

    init(adapter: TunnelTCPAdapter, remotePort: UInt16, mss: Int) {
        self.adapter = adapter
        self.remotePort = remotePort
        self.localPort = UInt16.random(in: 32768...65535)
        self.seq = UInt32.random(in: 0...UInt32.max)
        self.effectiveMSS = mss
    }

    func open() async throws {
        try await sendSyn()
        timerTask = Task { [weak self] in await self?.timerLoop() }
        let deadline = Date().addingTimeInterval(10)
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            lock.lock()
            if state == .connected { lock.unlock(); cont.resume(); return }
            if let failure { lock.unlock(); cont.resume(throwing: failure); return }
            connectCont = cont
            lock.unlock()
            Task { [weak self] in
                while Date() < deadline {
                    try? await Task.sleep(nanoseconds: 200_000_000)
                    guard let self else { return }
                    self.lock.lock()
                    let done = self.state == .connected || self.failure != nil
                    self.lock.unlock()
                    if done { return }
                    try? await self.sendSyn()
                }
                self?.failConnect(UserspaceTCP.TCPError.connectTimeout)
            }
        }
    }

    private func failConnect(_ error: Error) {
        lock.lock()
        let cont = connectCont; connectCont = nil
        if failure == nil { failure = error }
        lock.unlock()
        cont?.resume(throwing: error)
    }

    private func sendSyn() async throws {
        lock.lock()
        let s = seq
        lock.unlock()
        let seg = UserspaceTCP.Segment(
            sourcePort: localPort, destPort: remotePort, seq: s, ack: 0,
            flags: .syn, window: UserspaceTCP.advertisedWindow,
            options: Data([3, 3, UserspaceTCP.ourWindowScale]), payload: Data()
        )
        try await adapter.send(segment: seg)
    }

    private func sendAck() async {
        lock.lock()
        let seg = UserspaceTCP.Segment(
            sourcePort: localPort, destPort: remotePort, seq: seq, ack: ack,
            flags: .ack, window: UserspaceTCP.advertisedWindow, options: Data(), payload: Data()
        )
        lock.unlock()
        try? await adapter.send(segment: seg)
    }

    // MARK: Incoming

    func handle(_ seg: UserspaceTCP.Segment) async {
        var needsAck = false
        var connectResume: CheckedContinuation<Void, Error>?
        var readResumes: [(CheckedContinuation<Data, Error>, Result<Data, Error>)] = []
        lock.lock()
        if seg.flags.contains(.ack) {
            while let first = unacked.first {
                let end = first.seq &+ UInt32(first.data.count)
                if UserspaceTCP.seqLessOrEqual(end, seg.ack) { unacked.removeFirst() } else { break }
            }
        }
        if !seg.flags.contains(.syn) {
            peerWindow = UInt32(seg.window) << peerWScale
        }
        if seg.flags.contains(.rst) {
            if failure == nil { failure = UserspaceTCP.TCPError.connectionReset }
            state = .closed
            connectResume = connectCont; connectCont = nil
            let waiters = readWaiters; readWaiters.removeAll()
            let err = failure!
            lock.unlock()
            connectResume?.resume(throwing: err)
            for w in waiters { w.cont.resume(throwing: err) }
            return
        }
        switch state {
        case .waitingSynAck:
            if seg.flags.contains(.syn), seg.flags.contains(.ack) {
                ack = seg.seq &+ 1
                seq = seq &+ 1
                state = .connected
                peerWScale = UserspaceTCP.windowScale(fromOptions: seg.options) ?? 0
                peerWindow = UInt32(seg.window) << peerWScale
                if let peerMSS = UserspaceTCP.mss(fromOptions: seg.options) {
                    effectiveMSS = min(effectiveMSS, peerMSS)
                }
                needsAck = true
                connectResume = connectCont; connectCont = nil
            }
        case .connected:
            let segEnd = seg.seq &+ UInt32(seg.payload.count)
            let isKeepalive = seg.payload.isEmpty && !seg.flags.contains(.fin) && seg.seq &+ 1 == ack
            if isKeepalive {
                needsAck = true
            } else if !seg.payload.isEmpty {
                if UserspaceTCP.seqLessOrEqual(seg.seq, ack), UserspaceTCP.seqLess(ack, segEnd) {
                    let skip = Int(ack &- seg.seq)
                    readBuffer.append(Data(seg.payload.dropFirst(skip)))
                    ack = segEnd
                }
                needsAck = true
            }
            if seg.flags.contains(.fin) {
                if segEnd == ack {
                    ack = ack &+ 1
                    sawEOF = true
                }
                needsAck = true
            }
            readResumes = drainReadWaitersLocked()
        case .closed:
            break
        }
        lock.unlock()
        connectResume?.resume()
        for (cont, result) in readResumes { cont.resume(with: result) }
        if needsAck { await sendAck() }
        await flushWrites()
    }

    private func drainReadWaitersLocked() -> [(CheckedContinuation<Data, Error>, Result<Data, Error>)] {
        var out: [(CheckedContinuation<Data, Error>, Result<Data, Error>)] = []
        while let first = readWaiters.first {
            if first.exact {
                if readBuffer.count >= first.count {
                    let data = Data(readBuffer.prefix(first.count))
                    readBuffer.removeFirst(first.count)
                    readBuffer = Data(readBuffer)
                    readWaiters.removeFirst()
                    out.append((first.cont, .success(data)))
                } else if sawEOF {
                    readWaiters.removeFirst()
                    out.append((first.cont, .failure(UserspaceTCP.TCPError.connectionClosed)))
                } else { break }
            } else {
                if !readBuffer.isEmpty {
                    let data = Data(readBuffer.prefix(first.count))
                    readBuffer.removeFirst(data.count)
                    readBuffer = Data(readBuffer)
                    readWaiters.removeFirst()
                    out.append((first.cont, .success(data)))
                } else if sawEOF {
                    readWaiters.removeFirst()
                    out.append((first.cont, .success(Data())))
                } else { break }
            }
        }
        return out
    }

    // MARK: Outgoing

    private func flushWrites() async {
        while true {
            lock.lock()
            guard state == .connected, failure == nil, !writeQueue.isEmpty else { lock.unlock(); return }
            let windowAvail = Int(peerWindow) - bytesInFlight
            guard windowAvail > 0 else { lock.unlock(); return }
            let n = min(effectiveMSS, min(writeQueue.count, windowAvail))
            let chunk = Data(writeQueue.prefix(n))
            writeQueue.removeFirst(n)
            writeQueue = Data(writeQueue)
            let segSeq = seq
            seq = seq &+ UInt32(n)
            unacked.append(Unacked(seq: segSeq, data: chunk, sentAt: Date(), retries: 0))
            let seg = UserspaceTCP.Segment(
                sourcePort: localPort, destPort: remotePort, seq: segSeq, ack: ack,
                flags: [.psh, .ack], window: UserspaceTCP.advertisedWindow, options: Data(), payload: chunk
            )
            lock.unlock()
            do { try await adapter.send(segment: seg) } catch { transportFailed(error); return }
        }
    }

    private func timerLoop() async {
        while true {
            try? await Task.sleep(nanoseconds: 25_000_000)
            lock.lock()
            if state == .closed { lock.unlock(); return }
            let now = Date()
            var resend: Unacked?
            var exhausted = false
            if let first = unacked.first {
                let rto = 0.2 * pow(2.0, Double(min(first.retries, 5)))
                if now.timeIntervalSince(first.sentAt) >= rto {
                    if first.retries >= 5 { exhausted = true }
                    else {
                        unacked[0].retries += 1
                        unacked[0].sentAt = now
                        resend = unacked[0]
                    }
                }
            }
            let ackNow = ack
            lock.unlock()
            if exhausted { transportFailed(UserspaceTCP.TCPError.retransmitExhausted); return }
            if let resend {
                let seg = UserspaceTCP.Segment(
                    sourcePort: localPort, destPort: remotePort, seq: resend.seq, ack: ackNow,
                    flags: [.psh, .ack], window: UserspaceTCP.advertisedWindow, options: Data(), payload: resend.data
                )
                try? await adapter.send(segment: seg)
            }
        }
    }

    func transportFailed(_ error: Error) {
        lock.lock()
        if failure == nil { failure = error }
        state = .closed
        let connect = connectCont; connectCont = nil
        let waiters = readWaiters; readWaiters.removeAll()
        let err = failure!
        lock.unlock()
        connect?.resume(throwing: err)
        for w in waiters { w.cont.resume(throwing: err) }
        adapter.unregister(localPort: localPort)
    }

    // MARK: ByteStream

    func readExact(_ count: Int) async throws -> Data {
        try await cancellableRead(count: count, exact: true)
    }

    func readSome(max: Int) async throws -> Data {
        try await cancellableRead(count: max, exact: false)
    }

    /// 读等待必须响应 Task 取消：取消时摘掉自己的等待者并抛 CancellationError，
    /// 否则超时竞速（任务组）会在作用域退出时永远等这个读完成。
    private func cancellableRead(count: Int, exact: Bool) async throws -> Data {
        let id = UUID()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { cont in
                lock.lock()
                if let failure { lock.unlock(); cont.resume(throwing: failure); return }
                if state == .closed { lock.unlock(); cont.resume(throwing: ByteStreamError.closed); return }
                if Task.isCancelled { lock.unlock(); cont.resume(throwing: CancellationError()); return }
                readWaiters.append((id, count, exact, cont))
                let resumes = drainReadWaitersLocked()
                lock.unlock()
                for (c, result) in resumes { c.resume(with: result) }
            }
        } onCancel: {
            lock.lock()
            var found: CheckedContinuation<Data, Error>?
            readWaiters.removeAll { w in
                if w.id == id { found = w.cont; return true }
                return false
            }
            lock.unlock()
            found?.resume(throwing: CancellationError())
        }
    }

    func write(_ data: Data) async throws {
        lock.lock()
        if let failure { lock.unlock(); throw failure }
        writeQueue.append(data)
        lock.unlock()
        await flushWrites()
        // wait until queue drained into flight or failure
        while true {
            lock.lock()
            let done = writeQueue.isEmpty
            let f = failure
            lock.unlock()
            if let f { throw f }
            if done { return }
            try await Task.sleep(nanoseconds: 5_000_000)
            await flushWrites()
        }
    }

    func close() {
        lock.lock()
        if state == .closed { lock.unlock(); return }
        let seg = UserspaceTCP.Segment(
            sourcePort: localPort, destPort: remotePort, seq: seq, ack: ack,
            flags: [.fin, .ack], window: UserspaceTCP.advertisedWindow, options: Data(), payload: Data()
        )
        state = .closed
        if failure == nil { failure = ByteStreamError.closed }
        let err = failure!
        let waiters = readWaiters; readWaiters.removeAll()
        let connect = connectCont; connectCont = nil
        lock.unlock()
        // 关连接必须打断挂起的读/连接等待，否则超时关流也救不回挂死的自检。
        connect?.resume(throwing: err)
        for w in waiters { w.cont.resume(throwing: err) }
        Task { try? await adapter.send(segment: seg) }
        timerTask?.cancel()
        adapter.unregister(localPort: localPort)
    }
}
