import Foundation

// RemoteXPC transport (M2e): HTTP/2 framing + XPC object codec + RSD discovery.
// Semantics follow idevice xpc/mod.rs, xpc/format.rs, xpc/http2.

enum RemoteXPC {

    enum XPCError: Error, CustomStringConvertible {
        case connectionClosed
        case goAway(String)
        case streamReset(UInt32)
        case malformed(String)
        case serviceNotFound(String)
        case checkinFailed(String)
        case installFailed(String)

        var description: String {
            switch self {
            case .connectionClosed: return "RemoteXPC 连接已关闭"
            case .goAway(let m): return "HTTP/2 GOAWAY：\(m)"
            case .streamReset(let s): return "HTTP/2 流 \(s) 被重置"
            case .malformed(let m): return "RemoteXPC 格式错误：\(m)"
            case .serviceNotFound(let n): return "RSD 未发现服务：\(n)"
            case .checkinFailed(let m): return "RSD checkin 失败：\(m)"
            case .installFailed(let m): return "安装失败：\(m)"
            }
        }
    }

    // MARK: XPC object model

    indirect enum Object: Equatable {
        case null
        case bool(Bool)
        case int64(Int64)
        case uint64(UInt64)
        case double(Double)
        case string(String)
        case data(Data)
        case uuid(UUID)
        case array([Object])
        case dictionary([(String, Object)])
        case fileTransfer(msgId: UInt64, data: Object)

        static func == (lhs: Object, rhs: Object) -> Bool {
            switch (lhs, rhs) {
            case (.null, .null): return true
            case (.bool(let a), .bool(let b)): return a == b
            case (.int64(let a), .int64(let b)): return a == b
            case (.uint64(let a), .uint64(let b)): return a == b
            case (.double(let a), .double(let b)): return a == b
            case (.string(let a), .string(let b)): return a == b
            case (.data(let a), .data(let b)): return a == b
            case (.uuid(let a), .uuid(let b)): return a == b
            case (.array(let a), .array(let b)): return a == b
            case (.dictionary(let a), .dictionary(let b)):
                guard a.count == b.count else { return false }
                for (x, y) in zip(a, b) where x.0 != y.0 || x.1 != y.1 { return false }
                return true
            case (.fileTransfer(let i, let a), .fileTransfer(let j, let b)): return i == j && a == b
            default: return false
            }
        }

        func value(forKey key: String) -> Object? {
            guard case .dictionary(let entries) = self else { return nil }
            return entries.first { $0.0 == key }?.1
        }

        var asString: String? {
            switch self {
            case .string(let s): return s
            // 设备把 RSD 握手 UUID 以 XPC uuid 类型下发（idevice format.rs 同样
            // 把 Uuid 转字符串），只认 .string 会读成空（2026-12-18 真机实测）。
            case .uuid(let u): return u.uuidString
            default: return nil
            }
        }
        var asBool: Bool? { if case .bool(let b) = self { return b }; return nil }
        var asInt: Int64? {
            switch self {
            case .int64(let v): return v
            case .uint64(let v): return Int64(clamping: v)
            case .string(let s): return Int64(s)
            default: return nil
            }
        }
        var isEmptyDictionary: Bool {
            if case .dictionary(let d) = self { return d.isEmpty }
            return false
        }
    }

    // MARK: XPC object codec

    private static func padding(_ len: Int) -> Int { (4 - len % 4) % 4 }

    static func encodeObject(_ object: Object) -> Data {
        var buf = Data()
        buf.appendLE(UInt32(0x42133742))
        buf.appendLE(UInt32(5))
        encodeObject(object, into: &buf)
        return buf
    }

    private static func encodeObject(_ object: Object, into buf: inout Data) {
        switch object {
        case .null:
            buf.appendLE(UInt32(0x00001000))
        case .bool(let v):
            buf.appendLE(UInt32(0x00002000))
            buf.append(v ? 1 : 0)
            buf.append(contentsOf: [0, 0, 0])
        case .int64(let v):
            buf.appendLE(UInt32(0x00003000)); buf.appendLE(UInt64(bitPattern: v))
        case .uint64(let v):
            buf.appendLE(UInt32(0x00004000)); buf.appendLE(v)
        case .double(let v):
            buf.appendLE(UInt32(0x00005000)); buf.appendLE(v.bitPattern)
        case .data(let d):
            buf.appendLE(UInt32(0x00008000))
            buf.appendLE(UInt32(d.count))
            buf.append(d)
            buf.append(Data(count: padding(d.count)))
        case .string(let s):
            let bytes = Array(s.utf8)
            buf.appendLE(UInt32(0x00009000))
            buf.appendLE(UInt32(bytes.count + 1))
            buf.append(contentsOf: bytes); buf.append(0)
            buf.append(Data(count: padding(bytes.count + 1)))
        case .uuid(let u):
            buf.appendLE(UInt32(0x0000a000))
            withUnsafeBytes(of: u.uuid) { buf.append(contentsOf: $0) }
        case .array(let items):
            var content = Data()
            content.appendLE(UInt32(items.count))
            for item in items { encodeObject(item, into: &content) }
            buf.appendLE(UInt32(0x0000e000))
            buf.appendLE(UInt32(content.count))
            buf.append(content)
        case .dictionary(let entries):
            var content = Data()
            content.appendLE(UInt32(entries.count))
            for (key, value) in entries {
                let kb = Array(key.utf8)
                content.append(contentsOf: kb); content.append(0)
                content.append(Data(count: padding(kb.count + 1)))
                encodeObject(value, into: &content)
            }
            buf.appendLE(UInt32(0x0000f000))
            buf.appendLE(UInt32(content.count))
            buf.append(content)
        case .fileTransfer(let msgId, let inner):
            buf.appendLE(UInt32(0x0001a000))
            buf.appendLE(msgId)
            encodeObject(inner, into: &buf)
        }
    }

    static func decodeObject(_ data: Data) throws -> Object {
        guard data.count >= 8 else { throw XPCError.malformed("XPC 对象过短") }
        var reader = Reader(data: data)
        let magic = try reader.u32()
        guard magic == 0x42133742 else { throw XPCError.malformed("XPC 对象魔数错误") }
        let version = try reader.u32()
        guard version == 5 else { throw XPCError.malformed("XPC 对象版本 \(version)") }
        return try decodeObject(&reader)
    }

    private static func decodeObject(_ reader: inout Reader) throws -> Object {
        let type = try reader.u32()
        switch type {
        case 0x00001000: return .null
        case 0x00002000:
            let b = try reader.bytes(4)
            return .bool(b[b.startIndex] != 0)
        case 0x00003000: return .int64(Int64(bitPattern: try reader.u64()))
        case 0x00004000: return .uint64(try reader.u64())
        case 0x00005000: return .double(Double(bitPattern: try reader.u64()))
        case 0x00007000: _ = try reader.u64(); return .null // date: not needed for RSD/install
        case 0x00008000:
            let len = Int(try reader.u32())
            let d = try reader.bytes(len)
            try reader.skip(padding(len))
            return .data(d)
        case 0x00009000:
            let len = Int(try reader.u32())
            let raw = try reader.bytes(len)
            try reader.skip(padding(len))
            let trimmed = raw.last == 0 ? Data(raw.dropLast()) : raw
            return .string(String(decoding: trimmed, as: UTF8.self))
        case 0x0000a000:
            let raw = try reader.bytes(16)
            var uuidBytes = [UInt8](repeating: 0, count: 16)
            raw.copyBytes(to: &uuidBytes, count: 16)
            return .uuid(UUID(uuid: (uuidBytes[0], uuidBytes[1], uuidBytes[2], uuidBytes[3], uuidBytes[4], uuidBytes[5], uuidBytes[6], uuidBytes[7], uuidBytes[8], uuidBytes[9], uuidBytes[10], uuidBytes[11], uuidBytes[12], uuidBytes[13], uuidBytes[14], uuidBytes[15])))
        case 0x0000e000:
            _ = try reader.u32()
            let count = Int(try reader.u32())
            var items: [Object] = []
            for _ in 0..<count { items.append(try decodeObject(&reader)) }
            return .array(items)
        case 0x0000f000:
            _ = try reader.u32()
            let count = Int(try reader.u32())
            var entries: [(String, Object)] = []
            for _ in 0..<count {
                let key = try reader.cString()
                entries.append((key, try decodeObject(&reader)))
            }
            return .dictionary(entries)
        case 0x0001a000:
            let msgId = try reader.u64()
            return .fileTransfer(msgId: msgId, data: try decodeObject(&reader))
        default:
            throw XPCError.malformed("未知 XPC 类型 0x\(String(type, radix: 16))")
        }
    }

    struct Reader {
        let data: Data
        var offset: Int = 0
        mutating func u32() throws -> UInt32 {
            let b = try bytes(4)
            return UInt32(b[b.startIndex]) | UInt32(b[b.startIndex + 1]) << 8 | UInt32(b[b.startIndex + 2]) << 16 | UInt32(b[b.startIndex + 3]) << 24
        }
        mutating func u64() throws -> UInt64 {
            let b = try bytes(8)
            var v: UInt64 = 0
            for i in 0..<8 { v |= UInt64(b[b.startIndex + i]) << (8 * i) }
            return v
        }
        mutating func bytes(_ n: Int) throws -> Data {
            guard offset + n <= data.count else { throw XPCError.malformed("XPC 数据截断") }
            let out = Data(data[(data.startIndex + offset)..<(data.startIndex + offset + n)])
            offset += n
            return out
        }
        mutating func skip(_ n: Int) throws { _ = try bytes(n) }
        mutating func cString() throws -> String {
            var out: [UInt8] = []
            while true {
                let b = try bytes(1)
                if b[b.startIndex] == 0 { break }
                out.append(b[b.startIndex])
            }
            try skip(RemoteXPC.padding(out.count + 1))
            return String(decoding: out, as: UTF8.self)
        }
    }

    // MARK: XPC message wrapper

    struct Message {
        var flags: UInt32
        var object: Object?
        var messageId: UInt64
    }

    static func encodeMessage(flags: UInt32, object: Object?, messageId: UInt64) -> Data {
        var out = Data()
        out.appendLE(UInt32(0x29b00b92))
        out.appendLE(flags)
        if let object {
            let body = encodeObject(object)
            out.appendLE(UInt64(body.count))
            out.appendLE(messageId)
            out.append(body)
        } else {
            out.appendLE(UInt64(0))
            out.appendLE(messageId)
        }
        return out
    }

    /// Returns nil when more bytes are needed.
    static func decodeMessage(_ data: Data) throws -> (Message, Int)? {
        guard data.count >= 24 else { return nil }
        let b = data.startIndex
        func le32(_ o: Int) -> UInt32 { UInt32(data[b + o]) | UInt32(data[b + o + 1]) << 8 | UInt32(data[b + o + 2]) << 16 | UInt32(data[b + o + 3]) << 24 }
        func le64(_ o: Int) -> UInt64 { (0..<8).reduce(UInt64(0)) { $0 | UInt64(data[b + o + $1]) << (8 * $1) } }
        guard le32(0) == 0x29b00b92 else { throw XPCError.malformed("XPC 消息魔数错误") }
        let rawBodyLen = le64(8)
        guard rawBodyLen <= 64 * 1024 * 1024 else { throw XPCError.malformed("XPC 消息体过大 \(rawBodyLen)") }
        let bodyLen = Int(rawBodyLen)
        guard data.count >= 24 + bodyLen else { return nil }
        let object = bodyLen > 0 ? try decodeObject(Data(data[(b + 24)..<(b + 24 + bodyLen)])) : nil
        return (Message(flags: le32(4), object: object, messageId: le64(16)), 24 + bodyLen)
    }
}

extension Data {
    mutating func appendLE(_ v: UInt32) {
        append(UInt8(v & 0xFF)); append(UInt8((v >> 8) & 0xFF)); append(UInt8((v >> 16) & 0xFF)); append(UInt8((v >> 24) & 0xFF))
    }
    mutating func appendLE(_ v: UInt64) {
        for i in 0..<8 { append(UInt8((v >> (8 * i)) & 0xFF)) }
    }
}

// MARK: - HTTP/2 client

final class HTTP2Client: @unchecked Sendable {
    private let stream: ByteStream
    private var recvBuffer = Data()
    private var cache: [UInt32: [Data]] = [:]
    private var connSendWindow: Int64 = 65535
    private var streamSendWindows: [UInt32: Int64] = [:]
    private var peerInitialWindow: Int64 = 65535

    init(stream: ByteStream) { self.stream = stream }

    func start() async throws {
        try await stream.write(Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8))
    }

    private func frame(type: UInt8, flags: UInt8, streamId: UInt32, payload: Data) -> Data {
        var out = Data()
        out.append(UInt8((payload.count >> 16) & 0xFF)); out.append(UInt8((payload.count >> 8) & 0xFF)); out.append(UInt8(payload.count & 0xFF))
        out.append(type); out.append(flags)
        out.append(UInt8((streamId >> 24) & 0x7F)); out.append(UInt8((streamId >> 16) & 0xFF)); out.append(UInt8((streamId >> 8) & 0xFF)); out.append(UInt8(streamId & 0xFF))
        out.append(payload)
        return out
    }

    func sendSettings() async throws {
        var payload = Data()
        payload.append(contentsOf: [0, 3]); payload.appendBE(UInt32(100))
        payload.append(contentsOf: [0, 4]); payload.appendBE(UInt32(1048576))
        try await stream.write(frame(type: 0x04, flags: 0, streamId: 0, payload: payload))
    }

    func windowUpdate(increment: UInt32, streamId: UInt32) async throws {
        var payload = Data(); payload.appendBE(increment)
        try await stream.write(frame(type: 0x08, flags: 0, streamId: streamId, payload: payload))
    }

    func openStream(_ streamId: UInt32) async throws {
        cache[streamId] = cache[streamId] ?? []
        try await stream.write(frame(type: 0x01, flags: 0x04, streamId: streamId, payload: Data()))
    }

    func sendData(_ payload: Data, streamId: UInt32, endStream: Bool = false) async throws {
        if payload.isEmpty {
            try await stream.write(frame(type: 0x00, flags: endStream ? 0x01 : 0, streamId: streamId, payload: Data()))
            return
        }
        var offset = 0
        while offset < payload.count {
            let chunk = Data(payload[(payload.startIndex + offset)..<min(payload.endIndex, payload.startIndex + offset + 16384)])
            while connSendWindow < Int64(chunk.count) || streamWindow(streamId) < Int64(chunk.count) {
                try await pump()
            }
            let isLast = offset + chunk.count >= payload.count
            try await stream.write(frame(type: 0x00, flags: (endStream && isLast) ? 0x01 : 0, streamId: streamId, payload: chunk))
            connSendWindow -= Int64(chunk.count)
            streamSendWindows[streamId] = streamWindow(streamId) - Int64(chunk.count)
            offset += chunk.count
        }
    }

    private func streamWindow(_ streamId: UInt32) -> Int64 {
        if let w = streamSendWindows[streamId] { return w }
        streamSendWindows[streamId] = peerInitialWindow
        return peerInitialWindow
    }

    func read(streamId: UInt32) async throws -> Data {
        cache[streamId] = cache[streamId] ?? []
        while true {
            if var queue = cache[streamId], !queue.isEmpty {
                let first = queue.removeFirst()
                cache[streamId] = queue
                return first
            }
            try await pump()
        }
    }

    private func nextFrame() async throws -> (type: UInt8, flags: UInt8, streamId: UInt32, payload: Data) {
        while true {
            if recvBuffer.count >= 9 {
                let b = recvBuffer.startIndex
                let len = Int(recvBuffer[b]) << 16 | Int(recvBuffer[b + 1]) << 8 | Int(recvBuffer[b + 2])
                // 设备帧不超过我们声明的默认上限量级；超大长度只可能是流失步，快速失败而不是等满 16MB。
                guard len <= 1024 * 1024 else { throw RemoteXPC.XPCError.malformed("HTTP/2 帧过大 \(len)，流可能已失步") }
                if recvBuffer.count >= 9 + len {
                    let type = recvBuffer[b + 3]
                    let flags = recvBuffer[b + 4]
                    let sid = UInt32(recvBuffer[b + 5] & 0x7F) << 24 | UInt32(recvBuffer[b + 6]) << 16 | UInt32(recvBuffer[b + 7]) << 8 | UInt32(recvBuffer[b + 8])
                    let payload = Data(recvBuffer[(b + 9)..<(b + 9 + len)])
                    recvBuffer.removeFirst(9 + len)
                    recvBuffer = Data(recvBuffer)
                    return (type, flags, sid, payload)
                }
            }
            let chunk = try await stream.readSome(max: 65536)
            if chunk.isEmpty { throw RemoteXPC.XPCError.connectionClosed }
            recvBuffer.append(chunk)
        }
    }

    private func pump() async throws {
        let (type, flags, streamId, payload) = try await nextFrame()
        switch type {
        case 0x04: // SETTINGS
            if flags & 0x01 == 0 {
                var i = payload.startIndex
                while i + 6 <= payload.endIndex {
                    let id = UInt16(payload[i]) << 8 | UInt16(payload[i + 1])
                    let value = UInt32(payload[i + 2]) << 24 | UInt32(payload[i + 3]) << 16 | UInt32(payload[i + 4]) << 8 | UInt32(payload[i + 5])
                    if id == 4 {
                        let delta = Int64(value) - peerInitialWindow
                        peerInitialWindow = Int64(value)
                        for k in streamSendWindows.keys { streamSendWindows[k]! += delta }
                    }
                    i += 6
                }
                try await stream.write(frame(type: 0x04, flags: 0x01, streamId: 0, payload: Data()))
            }
        case 0x08: // WINDOW_UPDATE
            guard payload.count == 4 else { throw RemoteXPC.XPCError.malformed("WINDOW_UPDATE 长度错误") }
            let inc = UInt32(payload[payload.startIndex]) << 24 | UInt32(payload[payload.startIndex + 1]) << 16 | UInt32(payload[payload.startIndex + 2]) << 8 | UInt32(payload[payload.startIndex + 3])
            if streamId == 0 { connSendWindow += Int64(inc) }
            else { streamSendWindows[streamId] = streamWindow(streamId) + Int64(inc) }
        case 0x00: // DATA
            var data = payload
            if flags & 0x08 != 0 { // PADDED：首字节是填充长度，尾部填充不属于数据
                guard let padLen = data.first.map(Int.init), padLen + 1 <= data.count else {
                    throw RemoteXPC.XPCError.malformed("HTTP/2 DATA 填充长度异常")
                }
                data = Data(data.dropFirst().dropLast(padLen))
            }
            cache[streamId, default: []].append(data)
            if !payload.isEmpty {
                // 流控按帧载荷（含填充）计，补窗用原始长度。
                try await windowUpdate(increment: UInt32(payload.count), streamId: 0)
                try await windowUpdate(increment: UInt32(payload.count), streamId: streamId)
            }
        case 0x03: // RST_STREAM
            throw RemoteXPC.XPCError.streamReset(streamId)
        case 0x07: // GOAWAY
            let msg = payload.count > 8 ? String(decoding: payload.dropFirst(8), as: UTF8.self) : ""
            throw RemoteXPC.XPCError.goAway(msg)
        case 0x06: // PING → ACK
            if flags & 0x01 == 0 {
                try await stream.write(frame(type: 0x06, flags: 0x01, streamId: 0, payload: payload))
            }
        default:
            break // HEADERS and others: ignore
        }
    }
}

extension Data {
    mutating func appendBE(_ v: UInt32) {
        append(UInt8((v >> 24) & 0xFF)); append(UInt8((v >> 16) & 0xFF)); append(UInt8((v >> 8) & 0xFF)); append(UInt8(v & 0xFF))
    }
}

// MARK: - RemoteXPC client + RSD

final class RemoteXPCClient: @unchecked Sendable {
    private let h2: HTTP2Client
    private var partial: [UInt32: Data] = [:]
    private let rootId: UInt64 = 1

    private init(h2: HTTP2Client) { self.h2 = h2 }

    static func connect(stream: ByteStream) async throws -> RemoteXPCClient {
        let h2 = HTTP2Client(stream: stream)
        try await h2.start()
        return RemoteXPCClient(h2: h2)
    }

    func doHandshake() async throws {
        // 顺序严格对齐 idevice xpc/mod.rs do_handshake：空字典 → 0x201 → 开回复流 → InitHandshake。
        try await h2.sendSettings()
        try await h2.windowUpdate(increment: 983041, streamId: 0)
        try await h2.openStream(1)
        try await sendRoot(flags: 0x00000001, object: .dictionary([]))
        try await sendRoot(flags: 0x201, object: nil)
        try await h2.openStream(3)
        try await sendReply(flags: 0x00400000 | 0x00000001, object: nil)
    }

    private func sendRoot(flags: UInt32, object: RemoteXPC.Object?) async throws {
        try await h2.sendData(RemoteXPC.encodeMessage(flags: flags, object: object, messageId: rootId), streamId: 1)
    }

    private func sendReply(flags: UInt32, object: RemoteXPC.Object?) async throws {
        try await h2.sendData(RemoteXPC.encodeMessage(flags: flags, object: object, messageId: rootId), streamId: 3)
    }

    func recvRoot() async throws -> RemoteXPC.Object {
        while true {
            var buf = partial[1] ?? Data()
            if let (msg, consumed) = try RemoteXPC.decodeMessage(buf) {
                buf.removeFirst(consumed)
                partial[1] = Data(buf)
                if let object = msg.object, !object.isEmptyDictionary {
                    return object
                }
                continue
            }
            let chunk = try await h2.read(streamId: 1)
            buf.append(chunk)
            partial[1] = buf
        }
    }
}

struct RSDService {
    var name: String
    var entitlement: String
    var port: UInt16
    var usesRemoteXPC: Bool
}

struct RSDHandshake {
    var services: [String: RSDService]
    var protocolVersion: Int64
    var uuid: String

    static func perform(stream: ByteStream) async throws -> RSDHandshake {
        // 对齐 idevice services/rsd.rs：do_handshake 后直接读根消息，不发客户端握手字典。
        let root = try await withStreamTimeout(30, stream: stream, label: "RSD 握手") {
            let client = try await RemoteXPCClient.connect(stream: stream)
            try await client.doHandshake()
            return try await client.recvRoot()
        }
        guard let servicesObj = root.value(forKey: "Services"),
              case .dictionary(let serviceEntries) = servicesObj else {
            throw RemoteXPC.XPCError.malformed("RSD 握手缺 Services")
        }
        var services: [String: RSDService] = [:]
        for (name, value) in serviceEntries {
            guard let entitlement = value.value(forKey: "Entitlement")?.asString,
                  let portValue = value.value(forKey: "Port")?.asInt else { continue }
            let usesXPC = value.value(forKey: "Properties")?.value(forKey: "UsesRemoteXPC")?.asBool ?? false
            services[name] = RSDService(name: name, entitlement: entitlement, port: UInt16(clamping: portValue), usesRemoteXPC: usesXPC)
        }
        let version = root.value(forKey: "MessagingProtocolVersion")?.asInt ?? 0
        let uuid = root.value(forKey: "UUID")?.asString ?? ""
        return RSDHandshake(services: services, protocolVersion: version, uuid: uuid)
    }
}

// MARK: - RSD service connection (checkin + plist)

enum RSDServiceConnection {
    static func checkin(over stream: ByteStream, label: String = "") async throws {
        try await withStreamTimeout(30, stream: stream, label: "RSD checkin") {
            try await sendPlist(["Label": label, "ProtocolVersion": "2", "Request": "RSDCheckin"], over: stream)
            let first = try await readPlist(over: stream)
            guard (first["Request"] as? String) == "RSDCheckin" else {
                throw RemoteXPC.XPCError.checkinFailed("首个响应不是 RSDCheckin（Request=\(first["Request"] as? String ?? "缺失")，键：\(first.keys.sorted().joined(separator: ","))）")
            }
            let second = try await readPlist(over: stream)
            guard (second["Request"] as? String) == "StartService" else {
                throw RemoteXPC.XPCError.checkinFailed("第二个响应不是 StartService（Request=\(second["Request"] as? String ?? "缺失")，键：\(second.keys.sorted().joined(separator: ","))）")
            }
            // 隧道内 shim 服务应为明文（隧道本身已加密）；若设备要求 EnableSSL，
            // RP 配对材料做不了 lockdown 证书升级，必须明确失败而不是拿明文硬解析。
            if (second["EnableSSL"] as? Bool) == true {
                AppLog.warn("install", "StartService 要求 EnableSSL，响应键：\(second.keys.sorted().joined(separator: ","))")
                throw RemoteXPC.XPCError.checkinFailed("StartService 要求 EnableSSL，当前配对材料无法升级（响应键：\(second.keys.sorted().joined(separator: ","))）")
            }
        }
    }

    static func sendPlist(_ dict: [String: Any], over stream: ByteStream) async throws {
        let data = try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
        var framed = Data()
        framed.appendBE(UInt32(data.count))
        framed.append(data)
        try await stream.write(framed)
    }

    static func readPlist(over stream: ByteStream) async throws -> [String: Any] {
        let lenData = try await stream.readExact(4)
        let len = Int(lenData[lenData.startIndex]) << 24 | Int(lenData[lenData.startIndex + 1]) << 16 | Int(lenData[lenData.startIndex + 2]) << 8 | Int(lenData[lenData.startIndex + 3])
        guard len > 0, len < 64 * 1024 * 1024 else { throw RemoteXPC.XPCError.malformed("plist 长度异常 \(len)") }
        let body = try await stream.readExact(len)
        let obj = try PropertyListSerialization.propertyList(from: body, options: [], format: nil)
        guard let dict = obj as? [String: Any] else { throw RemoteXPC.XPCError.malformed("plist 不是字典") }
        return dict
    }
}


/// lockdown 服务（RSD 隧道内 com.apple.mobile.lockdown.remote.trusted）：
/// UDID 的权威来源是 lockdown 的 UniqueDeviceID（idevice lib.rs 同样如此），
/// RSD 握手 UUID 只是隧道身份标识，不能直接当 UDID 注册设备。
enum LockdownClient {
    enum LockdownError: Error, LocalizedError {
        case badResponse(String)
        var errorDescription: String? {
            switch self {
            case .badResponse(let m): return "lockdown 响应异常：\(m)"
            }
        }
    }

    static func getValue(key: String, over stream: ByteStream) async throws -> Any? {
        try await withStreamTimeout(30, stream: stream, label: "lockdown GetValue") {
            try await RSDServiceConnection.sendPlist(["Request": "QueryType"], over: stream)
            let queryType = try await RSDServiceConnection.readPlist(over: stream)
            guard (queryType["Type"] as? String) == "com.apple.mobile.lockdown" else {
                throw LockdownError.badResponse("QueryType 返回 \(queryType["Type"] as? String ?? "缺失")")
            }
            try await RSDServiceConnection.sendPlist(["Request": "GetValue", "Key": key], over: stream)
            let response = try await RSDServiceConnection.readPlist(over: stream)
            if let error = response["Error"] as? String {
                throw LockdownError.badResponse("GetValue \(key) 被拒：\(error)")
            }
            return response["Value"]
        }
    }

    static func deviceUDID(over stream: ByteStream) async throws -> String {
        let value = try await getValue(key: "UniqueDeviceID", over: stream)
        guard let udid = value as? String, !udid.isEmpty else {
            throw LockdownError.badResponse("UniqueDeviceID 缺失或非字符串")
        }
        return udid
    }
}
