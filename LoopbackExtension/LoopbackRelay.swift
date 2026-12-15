import Foundation
import Network
import NetworkExtension

/// 用户态 TCP 中继。
///
/// utun 上只路由 10.7.0.0/24。App（或系统守护进程）连接 `10.7.0.1:<port>` 时，SYN 进入本中继；
/// 中继以普通 TCP 连接设备本机 `127.0.0.1:<port>`，并把双向字节流翻译回 TCP 分段写回 utun。
/// 这样设备侧服务（remoted / lockdownd 等）看到的对端地址是 utun 的 10.7.0.1，而不是回环，
/// 从而接受来自「本机回环」的连接 —— 这就是自动续签无需电脑的传输层基础。
///
/// 取舍：utun 是本地无损、保序通道，因此这里不做重传 / 拥塞控制 / 乱序重组，
/// 只维护最小状态机（SYN、数据、FIN、RST + 序号推进），复杂度保持可审查。
final class LoopbackRelay {

    private final class Connection {
        let key: UInt32
        let clientPort: UInt16
        let serverPort: UInt16
        var rcvNxt: UInt32
        var sndNxt: UInt32
        var peerReady = false
        var pendingFromClient: [Data] = []
        var peer: NWConnection?
        var finFromClient = false
        var finSent = false
        var lastActivity = Date()
        var reset = false

        init(key: UInt32, clientPort: UInt16, serverPort: UInt16, clientSeq: UInt32, isn: UInt32) {
            self.key = key
            self.clientPort = clientPort
            self.serverPort = serverPort
            self.rcvNxt = clientSeq &+ 1
            self.sndNxt = isn
        }
    }

    private let flow: NEPacketTunnelFlow
    private let gateway: UInt32
    private let queue = DispatchQueue(label: "com.loopsign.loopback.relay")
    private var connections: [UInt32: Connection] = [:]
    private var timer: DispatchSourceTimer?
    private var isnCounter: UInt32 = 0x4C53_0000
    private var running = false

    private var totalConnections = 0
    private var bytesToDevice: UInt64 = 0
    private var bytesFromDevice: UInt64 = 0
    private var droppedPackets: UInt64 = 0
    private var startedAt: Date?

    init(flow: NEPacketTunnelFlow, gateway: String) {
        self.flow = flow
        self.gateway = LoopbackRelay.parseIPv4(gateway) ?? 0x0A07_0001
    }

    // MARK: - Lifecycle

    func start() {
        queue.async { [weak self] in
            guard let self, !self.running else { return }
            self.running = true
            self.startedAt = Date()
            let t = DispatchSource.makeTimerSource(queue: self.queue)
            t.schedule(deadline: .now() + 15, repeating: 15)
            t.setEventHandler { [weak self] in self?.sweep() }
            t.resume()
            self.timer = t
            self.readNext()
        }
    }

    func stop() {
        queue.async { [weak self] in
            guard let self else { return }
            self.running = false
            self.timer?.cancel()
            self.timer = nil
            for conn in self.connections.values { self.teardown(conn, sendReset: true) }
            self.connections.removeAll()
        }
    }

    func snapshot() -> LoopbackStats {
        queue.sync {
            LoopbackStats(activeConnections: connections.count,
                          totalConnections: totalConnections,
                          bytesToDevice: bytesToDevice,
                          bytesFromDevice: bytesFromDevice,
                          droppedPackets: droppedPackets,
                          startedAt: startedAt)
        }
    }

    // MARK: - Packet intake

    private func readNext() {
        flow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            self.queue.async {
                for packet in packets { self.handle(packet) }
                if self.running { self.readNext() }
            }
        }
    }

    private func handle(_ packet: Data) {
        guard running else { return }
        let bytes = [UInt8](packet)
        // 部分系统会在 utun 包前附带 4 字节地址族头（AF_INET = 2）
        var base = 0
        if bytes.count >= 5, (bytes[0] >> 4) != 4, (bytes[4] >> 4) == 4 { base = 4 }
        guard bytes.count >= base + 40 else { droppedPackets += 1; return }

        let vihl = bytes[base]
        guard (vihl >> 4) == 4 else { droppedPackets += 1; return }
        let ihl = Int(vihl & 0x0F) * 4
        guard ihl >= 20, bytes.count >= base + ihl + 20 else { droppedPackets += 1; return }

        let totalLength = Int(readUInt16(bytes, base + 2))
        guard totalLength >= ihl + 20, base + totalLength <= bytes.count else { droppedPackets += 1; return }
        guard bytes[base + 9] == 6 else { droppedPackets += 1; return }          // 仅 TCP
        guard readUInt32(bytes, base + 16) == gateway else { droppedPackets += 1; return }

        let tcp = base + ihl
        let sport = readUInt16(bytes, tcp)
        let dport = readUInt16(bytes, tcp + 2)
        let seq = readUInt32(bytes, tcp + 4)
        let offFlags = readUInt16(bytes, tcp + 12)
        let dataOffset = Int((offFlags >> 12) & 0x0F) * 4
        let flags = UInt8(offFlags & 0x003F)
        guard dataOffset >= 20, tcp + dataOffset <= base + totalLength else { droppedPackets += 1; return }

        let payloadStart = tcp + dataOffset
        let payloadEnd = base + totalLength
        let payload = payloadEnd > payloadStart ? Data(bytes[payloadStart..<payloadEnd]) : Data()
        let key = (UInt32(sport) << 16) | UInt32(dport)

        if flags & 0x02 != 0 && flags & 0x10 == 0 {                               // SYN
            handleSYN(key: key, sport: sport, dport: dport, seq: seq)
            return
        }

        guard let conn = connections[key] else { return }                        // 孤儿包直接丢弃
        conn.lastActivity = Date()

        if flags & 0x04 != 0 {                                                   // RST
            finish(conn)
            return
        }
        if !payload.isEmpty { handleClientData(conn, seq: seq, payload: payload) }
        if flags & 0x01 != 0 { handleFIN(conn, seq: seq &+ UInt32(payload.count)) }
    }

    // MARK: - TCP state machine

    private func handleSYN(key: UInt32, sport: UInt16, dport: UInt16, seq: UInt32) {
        guard connections[key] == nil else { return }                            // 重复 SYN：忽略
        isnCounter &+= 64_000
        let conn = Connection(key: key, clientPort: sport, serverPort: dport, clientSeq: seq, isn: isnCounter)
        connections[key] = conn
        totalConnections += 1
        sendSegment(conn, flags: 0x12, payload: Data())                          // SYN | ACK
        conn.sndNxt &+= 1
        openPeer(conn)
    }

    private func handleClientData(_ conn: Connection, seq: UInt32, payload: Data) {
        let len = UInt32(payload.count)
        if seq == conn.rcvNxt {
            conn.rcvNxt &+= len
            bytesToDevice &+= UInt64(payload.count)
            if conn.peerReady, let peer = conn.peer {
                peer.send(content: payload, completion: .idempotent)
            } else {
                conn.pendingFromClient.append(payload)
            }
        }
        // 无论新数据、重传还是乱序，都回报当前期望序号
        sendSegment(conn, flags: 0x10, payload: Data())
    }

    private func handleFIN(_ conn: Connection, seq: UInt32) {
        if seq == conn.rcvNxt {
            conn.rcvNxt &+= 1
            conn.finFromClient = true
            conn.peer?.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .idempotent)
        }
        sendSegment(conn, flags: 0x10, payload: Data())
        if conn.finFromClient && conn.finSent { finish(conn) }
    }

    private func openPeer(_ conn: Connection) {
        guard let port = NWEndpoint.Port(rawValue: conn.serverPort) else {
            teardown(conn, sendReset: true)
            return
        }
        let peer = NWConnection(host: "127.0.0.1", port: port, using: .tcp)
        conn.peer = peer
        peer.stateUpdateHandler = { [weak self, weak conn] state in
            guard let self else { return }
            self.queue.async {
                guard let conn, !conn.reset, self.connections[conn.key] === conn else { return }
                switch state {
                case .ready:
                    conn.peerReady = true
                    for chunk in conn.pendingFromClient {
                        conn.peer?.send(content: chunk, completion: .idempotent)
                    }
                    conn.pendingFromClient.removeAll()
                case .failed, .waiting, .cancelled:
                    // 回环连接被拒绝 / 不可达：直接给客户端 RST
                    self.teardown(conn, sendReset: true)
                default:
                    break
                }
            }
        }
        peer.start(queue: queue)
        receiveFromPeer(conn)
    }

    private func receiveFromPeer(_ conn: Connection) {
        conn.peer?.receive(minimumIncompleteLength: 1, maximumLength: 1300) { [weak self, weak conn] data, _, isComplete, error in
            guard let self else { return }
            self.queue.async {
                guard let conn, !conn.reset, self.connections[conn.key] === conn else { return }
                if let data, !data.isEmpty {
                    conn.lastActivity = Date()
                    self.sendSegment(conn, flags: 0x18, payload: data)          // PSH | ACK
                    conn.sndNxt &+= UInt32(data.count)
                    self.bytesFromDevice &+= UInt64(data.count)
                }
                if error != nil {
                    self.teardown(conn, sendReset: true)
                    return
                }
                if isComplete {
                    if !conn.finSent {
                        self.sendSegment(conn, flags: 0x11, payload: Data())    // FIN | ACK
                        conn.sndNxt &+= 1
                        conn.finSent = true
                    }
                    if conn.finFromClient { self.finish(conn) }
                    return
                }
                self.receiveFromPeer(conn)
            }
        }
    }

    private func finish(_ conn: Connection) {
        conn.reset = true
        conn.peer?.cancel()
        conn.peer = nil
        conn.pendingFromClient.removeAll()
        if connections[conn.key] === conn { connections.removeValue(forKey: conn.key) }
    }

    private func teardown(_ conn: Connection, sendReset: Bool) {
        guard !conn.reset else { return }
        if sendReset { sendSegment(conn, flags: 0x14, payload: Data()) }         // RST | ACK
        finish(conn)
    }

    private func sweep() {
        let now = Date()
        for (key, conn) in connections where now.timeIntervalSince(conn.lastActivity) > 120 {
            teardown(conn, sendReset: true)
            connections.removeValue(forKey: key)
        }
    }

    // MARK: - Packet output

    private func sendSegment(_ conn: Connection, flags: UInt8, payload: Data) {
        let payloadCount = payload.count
        var packet = [UInt8](repeating: 0, count: 40 + payloadCount)

        // IPv4 头
        packet[0] = 0x45
        let total = UInt16(40 + payloadCount)
        packet[2] = UInt8(total >> 8)
        packet[3] = UInt8(total & 0xFF)
        packet[6] = 0x40                                                          // DF
        packet[8] = 64                                                            // TTL
        packet[9] = 6                                                             // TCP
        writeUInt32(&packet, 12, gateway)
        writeUInt32(&packet, 16, gateway)
        let ipSum = fold(checksumSum(packet, 0, 20))
        packet[10] = UInt8(ipSum >> 8)
        packet[11] = UInt8(ipSum & 0xFF)

        // TCP 头
        writeUInt16(&packet, 20, conn.serverPort)
        writeUInt16(&packet, 22, conn.clientPort)
        writeUInt32(&packet, 24, conn.sndNxt)
        writeUInt32(&packet, 28, conn.rcvNxt)
        packet[32] = 0x50                                                         // data offset = 5
        packet[33] = flags
        writeUInt16(&packet, 34, 0xFFFF)                                          // window
        for i in 0..<payloadCount { packet[40 + i] = payload[payload.startIndex + i] }

        // TCP 校验和（含伪首部）
        var pseudo = [UInt8](repeating: 0, count: 12)
        writeUInt32(&pseudo, 0, gateway)
        writeUInt32(&pseudo, 4, gateway)
        pseudo[9] = 6
        let tcpLen = UInt16(20 + payloadCount)
        pseudo[10] = UInt8(tcpLen >> 8)
        pseudo[11] = UInt8(tcpLen & 0xFF)
        let sum = checksumSum(pseudo, 0, 12) &+ checksumSum(packet, 20, 40 + payloadCount)
        let tcpSum = fold(sum)
        packet[36] = UInt8(tcpSum >> 8)
        packet[37] = UInt8(tcpSum & 0xFF)

        flow.writePackets([Data(packet)], withProtocols: [NSNumber(value: AF_INET)])
    }

    // MARK: - Byte helpers

    private func readUInt16(_ b: [UInt8], _ o: Int) -> UInt16 {
        (UInt16(b[o]) << 8) | UInt16(b[o + 1])
    }

    private func readUInt32(_ b: [UInt8], _ o: Int) -> UInt32 {
        (UInt32(b[o]) << 24) | (UInt32(b[o + 1]) << 16) | (UInt32(b[o + 2]) << 8) | UInt32(b[o + 3])
    }

    private func writeUInt16(_ b: inout [UInt8], _ o: Int, _ v: UInt16) {
        b[o] = UInt8(v >> 8)
        b[o + 1] = UInt8(v & 0xFF)
    }

    private func writeUInt32(_ b: inout [UInt8], _ o: Int, _ v: UInt32) {
        b[o] = UInt8(v >> 24)
        b[o + 1] = UInt8((v >> 16) & 0xFF)
        b[o + 2] = UInt8((v >> 8) & 0xFF)
        b[o + 3] = UInt8(v & 0xFF)
    }

    private func checksumSum(_ bytes: [UInt8], _ start: Int, _ end: Int) -> UInt32 {
        var sum: UInt32 = 0
        var i = start
        while i + 1 < end {
            sum &+= (UInt32(bytes[i]) << 8) | UInt32(bytes[i + 1])
            i += 2
        }
        if i < end { sum &+= UInt32(bytes[i]) << 8 }
        return sum
    }

    private func fold(_ sum: UInt32) -> UInt16 {
        var s = sum
        while s > 0xFFFF { s = (s & 0xFFFF) + (s >> 16) }
        return UInt16(~s & 0xFFFF)
    }

    private static func parseIPv4(_ string: String) -> UInt32? {
        let parts = string.split(separator: ".").compactMap { UInt8($0) }
        guard parts.count == 4 else { return nil }
        return (UInt32(parts[0]) << 24) | (UInt32(parts[1]) << 16) | (UInt32(parts[2]) << 8) | UInt32(parts[3])
    }
}
