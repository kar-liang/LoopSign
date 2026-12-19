import CommonCrypto
import CryptoKit
import Foundation

/// TLS 1.2 PSK 客户端（M2c）：只实现设备 createListener 隧道需要的部分——
/// TLS_PSK_WITH_AES_256_CBC_SHA384 (0x00AF) 与 TLS_PSK_WITH_AES_128_CBC_SHA (0x008C)，
/// 空 PSK identity、无证书。PSK = pair-verify 的原始共享密钥（encryptionKey）。
/// 语义对齐 idevice tls_psk.rs：PRF 哈希随套件（0x008C 用 SHA256、0x00AF 用 SHA384），
/// 记录 MAC 0x008C 用 HMAC-SHA1、0x00AF 用 HMAC-SHA384；服务端 Finished 校验不一致只记录不中断。
enum TLSPSK {
    enum Suite: Equatable {
        case aes128CbcSha      // 0x008C
        case aes256CbcSha384   // 0x00AF

        var bytes: [UInt8] { self == .aes256CbcSha384 ? [0x00, 0xAF] : [0x00, 0x8C] }
        var encKeyLen: Int { self == .aes256CbcSha384 ? 32 : 16 }
        var macKeyLen: Int { self == .aes256CbcSha384 ? 48 : 20 }
        var label: String { self == .aes256CbcSha384 ? "AES256-CBC-SHA384" : "AES128-CBC-SHA" }

        static func from(_ bytes: [UInt8]) -> Suite? {
            switch bytes {
            case [0x00, 0xAF]: return .aes256CbcSha384
            case [0x00, 0x8C]: return .aes128CbcSha
            default: return nil
            }
        }
    }

    enum TLSError: LocalizedError {
        case alert(level: UInt8, description: UInt8)
        case unexpectedContentType(UInt8)
        case unsupportedCipher([UInt8])
        case malformedHandshake(String)
        case macMismatch
        case recordTooShort
        case cryptoFailed
        case handshakeTimeout(String)

        var errorDescription: String? {
            switch self {
            case .alert(let level, let desc):
                return "TLS Alert level=\(level) desc=\(desc)（\(Self.alertName(desc))）"
            case .unexpectedContentType(let ct):
                return "TLS 收到意外记录类型 \(ct)"
            case .unsupportedCipher(let bytes):
                return "TLS 服务端选了不支持的套件 \(bytes.map { String(format: "%02x", $0) }.joined())"
            case .malformedHandshake(let detail):
                return "TLS 握手格式错误：\(detail)"
            case .macMismatch:
                return "TLS 记录 MAC 校验失败"
            case .recordTooShort:
                return "TLS 记录过短"
            case .cryptoFailed:
                return "TLS 加解密失败"
            case .handshakeTimeout(let detail):
                return detail
            }
        }

        private static func alertName(_ desc: UInt8) -> String {
            switch desc {
            case 0: return "close_notify"
            case 10: return "unexpected_message"
            case 20: return "bad_record_mac"
            case 40: return "handshake_failure"
            case 47: return "illegal_parameter"
            case 70: return "protocol_version"
            case 71: return "insufficient_security"
            case 80: return "internal_error"
            default: return "unknown"
            }
        }
    }

    struct KeyBlock {
        let clientMacKey: Data
        let serverMacKey: Data
        let clientWriteKey: Data
        let serverWriteKey: Data
        let suite: Suite
    }

    // MARK: - PRF 与密钥派生

    static func hmacPRF(secret: Data, label: String, seed: Data, length: Int, suite: Suite) -> Data {
        var labelSeed = Data(label.utf8)
        labelSeed.append(seed)
        var a = hmac(key: secret, data: labelSeed, suite: suite, forPRF: true)
        var out = Data()
        while out.count < length {
            var input = a
            input.append(labelSeed)
            out.append(hmac(key: secret, data: input, suite: suite, forPRF: true))
            a = hmac(key: secret, data: a, suite: suite, forPRF: true)
        }
        return out.prefix(length)
    }

    static func pskPremaster(psk: Data) -> Data {
        var out = Data()
        var len = UInt16(psk.count).bigEndian
        withUnsafeBytes(of: &len) { out.append(contentsOf: $0) }
        out.append(Data(count: psk.count))
        withUnsafeBytes(of: &len) { out.append(contentsOf: $0) }
        out.append(psk)
        return out
    }

    static func deriveMasterSecret(psk: Data, clientRandom: Data, serverRandom: Data, suite: Suite) -> Data {
        hmacPRF(secret: pskPremaster(psk: psk), label: "master secret",
                seed: clientRandom + serverRandom, length: 48, suite: suite)
    }

    static func deriveKeyBlock(master: Data, clientRandom: Data, serverRandom: Data, suite: Suite) -> KeyBlock {
        let macLen = suite.macKeyLen
        let keyLen = suite.encKeyLen
        let kb = hmacPRF(secret: master, label: "key expansion",
                         seed: serverRandom + clientRandom, length: macLen * 2 + keyLen * 2, suite: suite)
        var pos = 0
        func take(_ n: Int) -> Data { defer { pos += n }; return kb.subdata(in: pos..<(pos + n)) }
        return KeyBlock(clientMacKey: take(macLen), serverMacKey: take(macLen),
                        clientWriteKey: take(keyLen), serverWriteKey: take(keyLen), suite: suite)
    }

    static func finishedVerifyData(master: Data, label: String, transcript: Data, suite: Suite) -> Data {
        let hash: Data
        switch suite {
        case .aes256CbcSha384: hash = Data(SHA384.hash(data: transcript))
        case .aes128CbcSha: hash = Data(SHA256.hash(data: transcript))
        }
        return hmacPRF(secret: master, label: label, seed: hash, length: 12, suite: suite)
    }

    // MARK: - 记录层

    static func computeMAC(macKey: Data, seq: UInt64, contentType: UInt8, data: Data, suite: Suite) -> Data {
        var buf = Data()
        var seqBE = seq.bigEndian
        withUnsafeBytes(of: &seqBE) { buf.append(contentsOf: $0) }
        buf.append(contentsOf: [contentType, 0x03, 0x03])
        var lenBE = UInt16(data.count).bigEndian
        withUnsafeBytes(of: &lenBE) { buf.append(contentsOf: $0) }
        buf.append(data)
        return hmac(key: macKey, data: buf, suite: suite, forPRF: false)
    }

    static func encryptRecord(keys: KeyBlock, seq: UInt64, contentType: UInt8, plaintext: Data, iv: Data? = nil) throws -> Data {
        let mac = computeMAC(macKey: keys.clientMacKey, seq: seq, contentType: contentType, data: plaintext, suite: keys.suite)
        var payload = plaintext
        payload.append(mac)
        let padLen = 16 - (payload.count % 16)
        payload.append(Data(repeating: UInt8(padLen - 1), count: padLen))
        let useIV = iv ?? randomBytes(16)
        let ciphertext = try aesCBC(key: keys.clientWriteKey, iv: useIV, data: payload, encrypt: true)
        return useIV + ciphertext
    }

    static func decryptRecord(keys: KeyBlock, isServer: Bool, seq: UInt64, contentType: UInt8, encrypted: Data) throws -> Data {
        guard encrypted.count >= 32, encrypted.count % 16 == 0 else { throw TLSError.recordTooShort }
        let iv = encrypted.prefix(16)
        let ciphertext = encrypted.dropFirst(16)
        let readKey = isServer ? keys.serverWriteKey : keys.clientWriteKey
        let macKey = isServer ? keys.serverMacKey : keys.clientMacKey
        let decrypted = try aesCBC(key: readKey, iv: Data(iv), data: Data(ciphertext), encrypt: false)
        guard !decrypted.isEmpty else { throw TLSError.recordTooShort }
        let padValue = Int(decrypted[decrypted.count - 1])
        let contentLen = decrypted.count - (padValue + 1)
        let macLen = keys.suite.macKeyLen
        guard contentLen >= macLen, padValue < 16 else { throw TLSError.recordTooShort }
        let plaintext = decrypted.prefix(contentLen - macLen)
        let receivedMAC = decrypted.subdata(in: (contentLen - macLen)..<contentLen)
        let expectedMAC = computeMAC(macKey: macKey, seq: seq, contentType: contentType, data: Data(plaintext), suite: keys.suite)
        guard receivedMAC == expectedMAC else { throw TLSError.macMismatch }
        return Data(plaintext)
    }

    // MARK: - 握手报文

    static func makeRecord(contentType: UInt8, payload: Data) -> Data {
        var rec = Data([contentType, 0x03, 0x03])
        var lenBE = UInt16(payload.count).bigEndian
        withUnsafeBytes(of: &lenBE) { rec.append(contentsOf: $0) }
        rec.append(payload)
        return rec
    }

    static func makeHandshake(type: UInt8, body: Data) -> Data {
        var msg = Data([type])
        let len = UInt32(body.count)
        msg.append(contentsOf: [UInt8((len >> 16) & 0xFF), UInt8((len >> 8) & 0xFF), UInt8(len & 0xFF)])
        msg.append(body)
        return msg
    }

    static func clientHello(clientRandom: Data) -> Data {
        var body = Data([0x03, 0x03])
        body.append(clientRandom)
        body.append(0x00) // session_id len
        var suitesLen = UInt16(4).bigEndian
        withUnsafeBytes(of: &suitesLen) { body.append(contentsOf: $0) }
        body.append(contentsOf: Suite.aes256CbcSha384.bytes)
        body.append(contentsOf: Suite.aes128CbcSha.bytes)
        body.append(contentsOf: [0x01, 0x00]) // compression null
        return makeHandshake(type: 0x01, body: body)
    }

    static func parseHandshakeMessages(_ data: Data) -> [(type: UInt8, bytes: Data)] {
        var msgs: [(UInt8, Data)] = []
        var pos = 0
        while pos + 4 <= data.count {
            let type = data[pos]
            let len = (Int(data[pos + 1]) << 16) | (Int(data[pos + 2]) << 8) | Int(data[pos + 3])
            guard pos + 4 + len <= data.count else { break }
            msgs.append((type, data.subdata(in: pos..<(pos + 4 + len))))
            pos += 4 + len
        }
        return msgs
    }

    /// 握手消息累积器：TLS 允许一条握手消息跨多条记录分片，
    /// 逐条记录直接解析会把跨界消息丢掉；这里先攒齐再切分，残片留到下一条记录。
    struct HandshakeMessageBuffer {
        private var pending = Data()

        mutating func append(_ payload: Data) -> [(type: UInt8, bytes: Data)] {
            pending.append(payload)
            let msgs = TLSPSK.parseHandshakeMessages(pending)
            var consumed = 0
            for msg in msgs { consumed += msg.bytes.count }
            if consumed > 0 {
                pending.removeFirst(consumed)
                pending = Data(pending)
            }
            return msgs
        }
    }

    // MARK: - 底层原语

    static func hmac(key: Data, data: Data, suite: Suite, forPRF: Bool) -> Data {
        switch (suite, forPRF) {
        case (.aes256CbcSha384, _):
            return Data(HMAC<SHA384>.authenticationCode(for: data, using: SymmetricKey(data: key)))
        case (.aes128CbcSha, true):
            return Data(HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key)))
        case (.aes128CbcSha, false):
            var mac = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
            key.withUnsafeBytes { keyPtr in
                data.withUnsafeBytes { dataPtr in
                    CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA1), keyPtr.baseAddress, key.count,
                           dataPtr.baseAddress, data.count, &mac)
                }
            }
            return Data(mac)
        }
    }

    static func aesCBC(key: Data, iv: Data, data: Data, encrypt: Bool) throws -> Data {
        var out = Data(count: data.count + kCCBlockSizeAES128)
        let outCapacity = out.count
        var outLen = 0
        let status = out.withUnsafeMutableBytes { outPtr in
            data.withUnsafeBytes { dataPtr in
                key.withUnsafeBytes { keyPtr in
                    iv.withUnsafeBytes { ivPtr in
                        CCCrypt(CCOperation(encrypt ? kCCEncrypt : kCCDecrypt),
                                CCAlgorithm(kCCAlgorithmAES),
                                CCOptions(0), // 无填充，填充由 TLS 层处理
                                keyPtr.baseAddress, key.count,
                                ivPtr.baseAddress,
                                dataPtr.baseAddress, data.count,
                                outPtr.baseAddress, outCapacity,
                                &outLen)
                    }
                }
            }
        }
        guard status == kCCSuccess else { throw TLSError.cryptoFailed }
        return out.prefix(outLen)
    }

    static func randomBytes(_ count: Int) -> Data {
        var data = Data(count: count)
        _ = data.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!) }
        return data
    }
}

/// TLS-PSK 加密流：握手后按 ByteStream 语义读写应用数据（CDTunnel 载荷）。
final class TLSPSKStream: ByteStream, @unchecked Sendable {
    private let inner: ByteStream
    private let keys: TLSPSK.KeyBlock
    private var writeSeq: UInt64 = 1 // seq 0 已用于客户端 Finished
    private var readSeq: UInt64
    private var readBuffer = Data()
    private let lock = NSLock()
    private(set) var serverFinishedVerified = false

    private init(inner: ByteStream, keys: TLSPSK.KeyBlock, readSeq: UInt64, serverFinishedVerified: Bool) {
        self.inner = inner
        self.keys = keys
        self.readSeq = readSeq
        self.serverFinishedVerified = serverFinishedVerified
    }

    /// 带总超时的握手入口：底层 ByteStream 的 readExact 不响应 Task 取消，
    /// 超时时先关流把等待中的读打断，再抛明确的超时错误（避免自检无声挂死）。
    static func handshake(over stream: ByteStream, psk: Data, timeout: TimeInterval = 20) async throws -> TLSPSKStream {
        let flag = TimeoutFlag()
        return try await withThrowingTaskGroup(of: TLSPSKStream.self) { group in
            group.addTask { try await performHandshake(over: stream, psk: psk) }
            group.addTask {
                try await Task.sleep(nanoseconds: UInt64(timeout * 1_000_000_000))
                flag.mark()
                stream.close()
                throw TLSPSK.TLSError.handshakeTimeout("TLS-PSK 握手超时（\(Int(timeout))s 内未完成）")
            }
            defer { group.cancelAll() }
            do {
                return try await group.next()!
            } catch {
                if flag.isMarked {
                    throw TLSPSK.TLSError.handshakeTimeout("TLS-PSK 握手超时（\(Int(timeout))s 内未完成）")
                }
                throw error
            }
        }
    }

    private static func performHandshake(over stream: ByteStream, psk: Data) async throws -> TLSPSKStream {
        let clientRandom = TLSPSK.randomBytes(32)
        var transcript = Data()

        let ch = TLSPSK.clientHello(clientRandom: clientRandom)
        transcript.append(ch)
        try await stream.write(TLSPSK.makeRecord(contentType: 0x16, payload: ch))

        var serverRandom: Data?
        var selectedCipher: [UInt8]?
        var sawHelloDone = false
        var flightBuffer = TLSPSK.HandshakeMessageBuffer()
        while !sawHelloDone {
            let (ct, payload) = try await readRecord(stream)
            if ct == 21 { try throwAlert(payload) }
            guard ct == 0x16 else { throw TLSPSK.TLSError.unexpectedContentType(ct) }
            transcript.append(payload)
            for msg in flightBuffer.append(payload) {
                switch msg.type {
                case 0x02: // ServerHello
                    // Data(dropFirst) 重新归零索引，避免切片下标越界
                    let body = Data(msg.bytes.dropFirst(4))
                    guard body.count >= 2 + 32 + 1 else { throw TLSPSK.TLSError.malformedHandshake("ServerHello 过短") }
                    serverRandom = Data(body[2..<34])
                    let sidLen = Int(body[34])
                    guard body.count >= 35 + sidLen + 2 else { throw TLSPSK.TLSError.malformedHandshake("ServerHello 缺套件") }
                    selectedCipher = [body[35 + sidLen], body[36 + sidLen]]
                case 0x0E:
                    sawHelloDone = true
                default:
                    break // ServerKeyExchange（PSK hint）等忽略
                }
            }
        }
        guard let serverRandom, let selectedCipher else {
            throw TLSPSK.TLSError.malformedHandshake("未收到 ServerHello")
        }
        guard let suite = TLSPSK.Suite.from(selectedCipher) else {
            throw TLSPSK.TLSError.unsupportedCipher(selectedCipher)
        }
        AppLog.info("install", "TLS-PSK 服务端套件：\(suite.label)")

        let master = TLSPSK.deriveMasterSecret(psk: psk, clientRandom: clientRandom, serverRandom: serverRandom, suite: suite)
        let keys = TLSPSK.deriveKeyBlock(master: master, clientRandom: clientRandom, serverRandom: serverRandom, suite: suite)

        let cke = TLSPSK.makeHandshake(type: 0x10, body: Data([0x00, 0x00]))
        transcript.append(cke)
        try await stream.write(TLSPSK.makeRecord(contentType: 0x16, payload: cke))
        try await stream.write(TLSPSK.makeRecord(contentType: 0x14, payload: Data([0x01])))

        let vd = TLSPSK.finishedVerifyData(master: master, label: "client finished", transcript: transcript, suite: suite)
        let fin = TLSPSK.makeHandshake(type: 0x14, body: vd)
        transcript.append(fin)
        let encFin = try TLSPSK.encryptRecord(keys: keys, seq: 0, contentType: 0x16, plaintext: fin)
        try await stream.write(TLSPSK.makeRecord(contentType: 0x16, payload: encFin))

        var serverSeq: UInt64 = 0
        var verified = false
        var finishedBuffer = TLSPSK.HandshakeMessageBuffer()
        finishedLoop: while true {
            let (ct, payload) = try await readRecord(stream)
            if ct == 21 { try throwAlert(payload) }
            if ct == 0x14 { continue }
            guard ct == 0x16 || ct == 0x17 else { throw TLSPSK.TLSError.unexpectedContentType(ct) }
            let plaintext = try TLSPSK.decryptRecord(keys: keys, isServer: true, seq: serverSeq, contentType: 0x16, encrypted: payload)
            serverSeq += 1
            for msg in finishedBuffer.append(plaintext) {
                guard msg.type == 0x14 else {
                    throw TLSPSK.TLSError.malformedHandshake("服务端 Finished 缺失（收到握手类型 \(msg.type)）")
                }
                let expected = TLSPSK.finishedVerifyData(master: master, label: "server finished", transcript: transcript, suite: suite)
                verified = msg.bytes.dropFirst(4) == expected
                if verified {
                    AppLog.info("install", "TLS-PSK 服务端 Finished 校验通过")
                } else {
                    AppLog.warn("install", "TLS-PSK 服务端 Finished 校验不一致（继续）")
                }
                break finishedLoop
            }
        }
        AppLog.info("install", "TLS-PSK 握手完成")
        return TLSPSKStream(inner: stream, keys: keys, readSeq: serverSeq, serverFinishedVerified: verified)
    }

    private static func readRecord(_ stream: ByteStream) async throws -> (UInt8, Data) {
        let header = try await stream.readExact(5)
        let len = (Int(header[3]) << 8) | Int(header[4])
        let payload = len > 0 ? try await stream.readExact(len) : Data()
        return (header[0], payload)
    }

    private static func throwAlert(_ payload: Data) throws -> Never {
        throw TLSPSK.TLSError.alert(level: payload.first ?? 0, description: payload.count > 1 ? payload[1] : 0)
    }

    // MARK: - ByteStream

    func readExact(_ count: Int) async throws -> Data {
        while true {
            lock.lock()
            if readBuffer.count >= count {
                let chunk = Data(readBuffer.prefix(count))
                readBuffer.removeFirst(count)
                lock.unlock()
                return chunk
            }
            lock.unlock()
            try await fillBuffer()
        }
    }

    func readSome(max: Int) async throws -> Data {
        lock.lock()
        if !readBuffer.isEmpty {
            let chunk = Data(readBuffer.prefix(max))
            readBuffer.removeFirst(chunk.count)
            lock.unlock()
            return chunk
        }
        lock.unlock()
        try await fillBuffer()
        return try await readSome(max: max)
    }

    private var fillChain: Task<Void, Error>?

    private func fillBuffer() async throws {
        lock.lock()
        let previous = fillChain
        let task = Task { [self] in
            _ = try? await previous?.value
            try await fillBufferSerialized()
        }
        fillChain = task
        lock.unlock()
        try await task.value
    }

    private func fillBufferSerialized() async throws {
        let (ct, payload) = try await Self.readRecord(inner)
        guard ct == 0x17 || ct == 21 else { throw TLSPSK.TLSError.unexpectedContentType(ct) }
        lock.lock()
        let seq = readSeq
        readSeq += 1
        lock.unlock()
        // 握手后的 Alert 也是加密的（且占用一个序号）：先解密再解析两字节告警。
        let plaintext = try TLSPSK.decryptRecord(keys: keys, isServer: true, seq: seq, contentType: ct, encrypted: payload)
        if ct == 21 { try Self.throwAlert(plaintext) }
        lock.lock()
        readBuffer.append(plaintext)
        lock.unlock()
    }

    // 写链：多条用户态 TCP 连接并发写同一 TLS 流时，seq 分配、加密、底层写
    // 必须按序串行，否则记录乱序到达设备 → bad_record_mac / 连接重置
    //（0.1.33 真机：RSD 发现后隧道被重置，偶发 TLS Alert bad_record_mac）。
    private var writeChain: Task<Void, Error>?

    func write(_ data: Data) async throws {
        lock.lock()
        let previous = writeChain
        let task = Task { [self] in
            _ = try? await previous?.value
            try await writeSerialized(data)
        }
        writeChain = task
        lock.unlock()
        try await task.value
    }

    private func writeSerialized(_ data: Data) async throws {
        var offset = 0
        while offset < data.count {
            let chunk = data.subdata(in: offset..<min(offset + 16384, data.count))
            lock.lock()
            let seq = writeSeq
            writeSeq += 1
            lock.unlock()
            let encrypted = try TLSPSK.encryptRecord(keys: keys, seq: seq, contentType: 0x17, plaintext: chunk)
            try await inner.write(TLSPSK.makeRecord(contentType: 0x17, payload: encrypted))
            offset += chunk.count
        }
    }

    func close() {
        inner.close()
    }
}

/// 超时竞速标记：超时子任务关流后，握手子任务会先抛「连接已关闭」，
/// 靠这个标记把错误换回明确的超时信息。
final class TimeoutFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var marked = false

    func mark() {
        lock.lock()
        marked = true
        lock.unlock()
    }

    var isMarked: Bool {
        lock.lock()
        defer { lock.unlock() }
        return marked
    }
}
