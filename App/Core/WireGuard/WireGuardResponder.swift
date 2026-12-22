import CryptoKit
import Foundation

/// 与 SideStore.conf / Loopback.conf 相同的固定公开密钥约定。
///
/// 密钥固定且公开是刻意设计：应答器只监听 127.0.0.1，隧道只能到达本机，
/// 没有需要保护的秘密；固定密钥让一份 Loopback.conf 在所有 App 间通用
/// （SideStore 的 em_proxy、AltLoad 等都应答同一条隧道）。这里的「私钥」
/// 是公开常量，不是任何用户的私钥，不要与用户密钥材料混淆。
enum WireGuardLoopbackConfig {
    static let port: UInt16 = 51820
    /// WireGuard App 侧接口地址（写进 Loopback.conf）。
    static let interfaceAddress = "10.7.0.10/24"
    /// 只路由回环网关，其余流量与 DNS 不进隧道。
    static let allowedIPs = "10.7.0.1/32"
    static let endpoint = "127.0.0.1:51820"

    /// Loopback.conf 里 [Interface] 的私钥（WireGuard App 发起端）。
    static let clientPrivateKeyBase64 = "AIIeeUDvk3NeAFJ9BWCQvPJize/9WZibMnGJ/0rt5k4="
    /// 发起端静态公钥：应答器解密出的对端静态公钥必须等于它。
    static let clientPublicKeyBase64 = "ow01dGyrgRSrjln9bGb6fx0FwY5XKSVMTaoKQ2GDSkM="
    /// 应答端静态私钥（公开固定值）。
    static let responderPrivateKeyBase64 = "UI+sCDEketXDq6vOAidLe0mYiHogMh1TA2zg3CqlxEA="
    /// 应答端静态公钥：写进 Loopback.conf 的 [Peer] PublicKey。
    static let responderPublicKeyBase64 = "kHDoekeYhBvfW9a9UQ+UCmpbG423eejTjcjW+DT+JF0="

    /// 分享给官方 WireGuard App 导入的配置文件内容。
    /// 不写 PersistentKeepalive（否则无 App 应答时 WireGuard 会周期性呼叫），不写 DNS。
    static var configText: String {
        """
        [Interface]
        PrivateKey = \(clientPrivateKeyBase64)
        Address = \(interfaceAddress)

        [Peer]
        PublicKey = \(responderPublicKeyBase64)
        AllowedIPs = \(allowedIPs)
        Endpoint = \(endpoint)
        """
    }

    /// 把 Loopback.conf 写到临时目录供分享导入 WireGuard，文件名固定。
    /// 每次调用都重写，保证分享出去的永远是当前约定内容。
    static func writeConfigFile(
        directory: URL = FileManager.default.temporaryDirectory
    ) throws -> URL {
        let url = directory.appendingPathComponent("Loopback.conf", isDirectory: false)
        try (configText + "\n").write(to: url, atomically: true, encoding: .utf8)
        return url
    }
}

/// WireGuard 应答端状态机（Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s）。
///
/// 纯协议核心，不含 socket：输入一个 UDP 数据报，输出要回发的数据报（或 nil）。
/// 调用方（UDP 服务层）必须串行调用，本类不做内部同步。
///
/// 行为要点：
/// - 无 cookie 机制，mac2 恒零（只绑 127.0.0.1 时无需 DoS 防护）；
/// - initiation 先验 mac1，再解密静态公钥并与固定发起端公钥比对；
/// - TAI64N 时间戳严格递增才接受，防握手重放；
/// - 传输包计数器 64 位滑动窗口防重放；空明文为 keepalive，不回复；
/// - 解密出的 IPv4 包交换源/目的地址后加密发回（包反射，校验和不变）；
/// - 收到未知 session 的传输包时本端主动发起握手（WireGuard 自己要等约 15s），
///   限频 2 秒一次；这覆盖进程重启/被挂起后旧 session 失效的场景。
final class WireGuardResponder {
    private static let construction = Data("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".utf8)
    private static let identifier = Data("WireGuard v1 zx2c4 Jason@zx2c4.com".utf8)
    private static let labelMAC1 = Data("mac1----".utf8)

    private let staticPrivate: Curve25519.KeyAgreement.PrivateKey
    private let staticPublic: Data
    private let peerPublic: Data
    private let mac1Key: Data
    private let peerMAC1Key: Data
    private let now: () -> Date
    private let makeIndex: () -> UInt32
    private let makeEphemeral: () -> Curve25519.KeyAgreement.PrivateKey

    /// internal 供 @testable 测试构造传输包；生产代码不要直接改。
    var sessions: [UInt32: Session] = [:]
    private var lastTimestamp: [UInt8] = [UInt8](repeating: 0, count: 12)
    private var pending: Pending?
    private var lastInitiationAt: Date?

    /// 统计（供设置页诊断）：成功握手数、反射包数。
    private(set) var handshakeCount = 0
    private(set) var reflectedPacketCount = 0
    private(set) var lastReflectedAt: Date?

    init(privateKey: Data,
         peerPublicKey: Data,
         now: @escaping () -> Date = Date.init,
         makeIndex: @escaping () -> UInt32 = { UInt32.random(in: UInt32.min...UInt32.max) },
         makeEphemeral: @escaping () -> Curve25519.KeyAgreement.PrivateKey = { Curve25519.KeyAgreement.PrivateKey() }) {
        // 固定公开密钥在编译期已知合法；构造失败属于编程错误。
        self.staticPrivate = try! Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
        self.staticPublic = staticPrivate.publicKey.rawRepresentation
        self.peerPublic = peerPublicKey
        self.mac1Key = BLAKE2s.hash(parts: [Self.labelMAC1, staticPublic])
        self.peerMAC1Key = BLAKE2s.hash(parts: [Self.labelMAC1, peerPublicKey])
        self.now = now
        self.makeIndex = makeIndex
        self.makeEphemeral = makeEphemeral
    }

    /// 用固定公开密钥约定构造（生产路径）。
    convenience init() {
        self.init(
            privateKey: Data(base64Encoded: WireGuardLoopbackConfig.responderPrivateKeyBase64)!,
            peerPublicKey: Data(base64Encoded: WireGuardLoopbackConfig.clientPublicKeyBase64)!
        )
    }

    // MARK: - Entry point

    /// 处理一个数据报，返回要回发的数据报；无效包一律静默丢弃（返回 nil）。
    func handle(_ datagram: Data) -> Data? {
        let msg = [UInt8](datagram)
        guard let type = msg.first else { return nil }
        switch type {
        case 1 where msg.count == 148: return handleInitiation(msg)
        case 2 where msg.count == 92: return handleResponse(msg)
        case 4 where msg.count >= 32: return handleTransport(msg)
        default: return nil
        }
    }

    // MARK: - Handshake: responder side

    private func handleInitiation(_ msg: [UInt8]) -> Data? {
        guard mac1(key: mac1Key, message: Data(msg[0..<116])) == Data(msg[116..<132]) else { return nil }
        let theirIndex = Self.u32LE(msg, at: 4)
        let theirEphemeral = Data(msg[8..<40])
        let encryptedStatic = Data(msg[40..<88])
        let encryptedTimestamp = Data(msg[88..<116])

        var ck = BLAKE2s.hash(Self.construction)
        var h = BLAKE2s.hash(parts: [ck, Self.identifier])
        h = BLAKE2s.hash(parts: [h, staticPublic])
        ck = Self.kdf1(ck, theirEphemeral)
        h = BLAKE2s.hash(parts: [h, theirEphemeral])

        guard let es = dh(staticPrivate, theirEphemeral) else { return nil }
        var key: Data
        (ck, key) = Self.kdf2(ck, es)
        guard let theirStatic = Self.open(key: key, counter: 0, sealed: encryptedStatic, aad: h),
              theirStatic == peerPublic else { return nil }
        h = BLAKE2s.hash(parts: [h, encryptedStatic])

        guard let ss = dh(staticPrivate, theirStatic) else { return nil }
        (ck, key) = Self.kdf2(ck, ss)
        guard let timestamp = Self.open(key: key, counter: 0, sealed: encryptedTimestamp, aad: h),
              timestamp.count == 12 else { return nil }
        let timestampBytes = [UInt8](timestamp)
        guard lastTimestamp.lexicographicallyPrecedes(timestampBytes) else { return nil }
        lastTimestamp = timestampBytes
        h = BLAKE2s.hash(parts: [h, encryptedTimestamp])

        // Response
        let ephemeral = makeEphemeral()
        let ephemeralPublic = ephemeral.publicKey.rawRepresentation
        ck = Self.kdf1(ck, ephemeralPublic)
        h = BLAKE2s.hash(parts: [h, ephemeralPublic])
        guard let ee = dh(ephemeral, theirEphemeral),
              let se = dh(ephemeral, theirStatic) else { return nil }
        ck = Self.kdf1(ck, ee)
        ck = Self.kdf1(ck, se)
        let tau: Data
        (ck, tau, key) = Self.kdf3(ck, Data(count: 32)) // 无预共享密钥
        h = BLAKE2s.hash(parts: [h, tau])
        guard let empty = Self.seal(key: key, counter: 0, plaintext: Data(), aad: h) else { return nil }

        let ourIndex = freeIndex()
        var out = Data()
        out.append(contentsOf: [2, 0, 0, 0])
        out.append(Self.le32(ourIndex))
        out.append(Self.le32(theirIndex))
        out.append(ephemeralPublic)
        out.append(empty)
        out.append(mac1(key: peerMAC1Key, message: out))
        out.append(Data(count: 16)) // mac2 恒零

        // 发起→应答是第一把密钥，应答→发起是第二把。
        let (recvKey, sendKey) = Self.kdf2(ck, Data())
        keep(ourIndex: ourIndex, theirIndex: theirIndex, sendKey: sendKey, recvKey: recvKey)
        handshakeCount += 1
        return out
    }

    // MARK: - Handshake: initiator side (unknown-session recovery)

    private struct Pending {
        var ourIndex: UInt32
        var ephemeral: Curve25519.KeyAgreement.PrivateKey
        var chainKey: Data
        var hash: Data
    }

    /// 本端主动发起握手。限频 2 秒；pending 未答复时不重复发起由调用方状态保证，
    /// 这里只做时间限频（与参考实现一致）。
    func initiate() -> Data? {
        let current = now()
        if let last = lastInitiationAt, current.timeIntervalSince(last) < 2 { return nil }
        lastInitiationAt = current

        let ourIndex = freeIndex()
        let ephemeral = makeEphemeral()
        let ephemeralPublic = ephemeral.publicKey.rawRepresentation

        var ck = BLAKE2s.hash(Self.construction)
        var h = BLAKE2s.hash(parts: [ck, Self.identifier])
        h = BLAKE2s.hash(parts: [h, peerPublic])
        ck = Self.kdf1(ck, ephemeralPublic)
        h = BLAKE2s.hash(parts: [h, ephemeralPublic])

        guard let es = dh(ephemeral, peerPublic) else { return nil }
        var key: Data
        (ck, key) = Self.kdf2(ck, es)
        guard let encryptedStatic = Self.seal(key: key, counter: 0, plaintext: staticPublic, aad: h) else { return nil }
        h = BLAKE2s.hash(parts: [h, encryptedStatic])

        guard let ss = dh(staticPrivate, peerPublic) else { return nil }
        (ck, key) = Self.kdf2(ck, ss)
        guard let encryptedTimestamp = Self.seal(key: key, counter: 0, plaintext: Self.tai64n(now: current), aad: h) else { return nil }
        h = BLAKE2s.hash(parts: [h, encryptedTimestamp])

        var out = Data()
        out.append(contentsOf: [1, 0, 0, 0])
        out.append(Self.le32(ourIndex))
        out.append(ephemeralPublic)
        out.append(encryptedStatic)
        out.append(encryptedTimestamp)
        out.append(mac1(key: peerMAC1Key, message: out))
        out.append(Data(count: 16))

        pending = Pending(ourIndex: ourIndex, ephemeral: ephemeral, chainKey: ck, hash: h)
        return out
    }

    private func handleResponse(_ msg: [UInt8]) -> Data? {
        guard mac1(key: mac1Key, message: Data(msg[0..<60])) == Data(msg[60..<76]) else { return nil }
        guard let pending, Self.u32LE(msg, at: 8) == pending.ourIndex else { return nil }
        let theirIndex = Self.u32LE(msg, at: 4)
        let theirEphemeral = Data(msg[12..<44])

        var ck = Self.kdf1(pending.chainKey, theirEphemeral)
        var h = BLAKE2s.hash(parts: [pending.hash, theirEphemeral])
        guard let ee = dh(pending.ephemeral, theirEphemeral),
              let se = dh(staticPrivate, theirEphemeral) else { return nil }
        ck = Self.kdf1(ck, ee)
        ck = Self.kdf1(ck, se)
        let tau: Data
        var key: Data
        (ck, tau, key) = Self.kdf3(ck, Data(count: 32))
        h = BLAKE2s.hash(parts: [h, tau])
        guard Self.open(key: key, counter: 0, sealed: Data(msg[44..<60]), aad: h) != nil else { return nil }

        self.pending = nil
        // 本端是发起方：发送密钥是第一把，接收密钥是第二把。
        let (sendKey, recvKey) = Self.kdf2(ck, Data())
        keep(ourIndex: pending.ourIndex, theirIndex: theirIndex, sendKey: sendKey, recvKey: recvKey)
        handshakeCount += 1
        // 回一个空传输包确认：WireGuard 收到东西后才开始用新 session。
        guard var session = sessions[pending.ourIndex] else { return nil }
        let confirm = session.sealPacket(Data())
        sessions[pending.ourIndex] = session
        return confirm
    }

    // MARK: - Transport

    private func handleTransport(_ msg: [UInt8]) -> Data? {
        let ourIndex = Self.u32LE(msg, at: 4)
        let counter = Self.u64LE(msg, at: 8)
        guard var session = sessions[ourIndex] else {
            // 未知 session（旧进程/其他 App 建的）：主动握手，别让 WireGuard 干等。
            return initiate()
        }
        guard let packet = Self.open(key: session.recvKey, counter: counter, sealed: Data(msg[16...]), aad: Data()) else {
            return nil
        }
        guard session.acceptCounter(counter) else { return nil }
        sessions[ourIndex] = session
        if packet.isEmpty { return nil } // keepalive
        guard var reflected = Self.reflect(packet) else { return nil }
        // 填充到 16 的倍数（WireGuard 发送方惯例；接收方按 IP 头总长取包）。
        let padded = (reflected.count + 15) / 16 * 16
        if padded > reflected.count { reflected.append(Data(count: padded - reflected.count)) }
        guard var updated = sessions[ourIndex] else { return nil }
        let out = updated.sealPacket(reflected)
        sessions[ourIndex] = updated
        reflectedPacketCount += 1
        lastReflectedAt = now()
        return out
    }

    /// 交换 IPv4 包源/目的地址并按总长截断填充。非 IPv4 或畸形包返回 nil。
    /// 交换两个 32 位字段不改变 IP 头校验和与 TCP/UDP 伪首部和，无需重算。
    static func reflect(_ packet: Data) -> Data? {
        var bytes = [UInt8](packet)
        guard bytes.count >= 20, bytes[0] >> 4 == 4 else { return nil }
        let total = Int(bytes[2]) << 8 | Int(bytes[3])
        guard total >= 20, total <= bytes.count else { return nil }
        bytes = Array(bytes[0..<total])
        for i in 0..<4 {
            bytes.swapAt(12 + i, 16 + i)
        }
        return Data(bytes)
    }

    // MARK: - Sessions

    struct Session {
        var theirIndex: UInt32
        var sendKey: Data
        var recvKey: Data
        var sendCounter: UInt64 = 0
        var recvMax: UInt64 = 0
        var recvWindow: UInt64 = 0
        var createdAt: Date

        mutating func acceptCounter(_ counter: UInt64) -> Bool {
            if recvWindow == 0 && recvMax == 0 {
                recvMax = counter
                recvWindow = 1
                return true
            }
            if counter > recvMax {
                let shift = counter - recvMax
                recvWindow = shift >= 64 ? 0 : (recvWindow << shift)
                recvWindow |= 1
                recvMax = counter
                return true
            }
            let back = recvMax - counter
            guard back < 64, recvWindow & (UInt64(1) << back) == 0 else { return false }
            recvWindow |= UInt64(1) << back
            return true
        }

        mutating func sealPacket(_ packet: Data) -> Data {
            let counter = sendCounter
            sendCounter += 1
            // 传输密钥由握手派生，长度恒 32，seal 不会失败。
            let sealed = WireGuardResponder.seal(key: sendKey, counter: counter, plaintext: packet, aad: Data())!
            var out = Data()
            out.append(contentsOf: [4, 0, 0, 0])
            out.append(WireGuardResponder.le32(theirIndex))
            out.append(WireGuardResponder.le64(counter))
            out.append(sealed)
            return out
        }
    }

    private func keep(ourIndex: UInt32, theirIndex: UInt32, sendKey: Data, recvKey: Data) {
        let current = now()
        // 旧 session 短暂保留接在飞包；超过 200 秒或总数超过 3 个时淘汰最旧的。
        sessions = sessions.filter { current.timeIntervalSince($0.value.createdAt) < 200 }
        while sessions.count >= 3 {
            guard let oldest = sessions.min(by: { $0.value.createdAt < $1.value.createdAt })?.key else { break }
            sessions.removeValue(forKey: oldest)
        }
        sessions[ourIndex] = Session(theirIndex: theirIndex, sendKey: sendKey, recvKey: recvKey, createdAt: current)
    }

    private func freeIndex() -> UInt32 {
        while true {
            let candidate = makeIndex()
            if sessions[candidate] == nil, pending?.ourIndex != candidate {
                return candidate
            }
        }
    }

    // MARK: - Primitives

    private func mac1(key: Data, message: Data) -> Data {
        BLAKE2s.hash(message, digestLength: 16, key: key)
    }

    private func dh(_ privateKey: Curve25519.KeyAgreement.PrivateKey, _ publicKeyData: Data) -> Data? {
        guard let publicKey = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: publicKeyData),
              let secret = try? privateKey.sharedSecretFromKeyAgreement(with: publicKey) else {
            return nil
        }
        let data = secret.withUnsafeBytes { Data($0) }
        // 全零共享秘密（低阶点）必须拒绝。
        guard data.contains(where: { $0 != 0 }) else { return nil }
        return data
    }

    private static func nonce(counter: UInt64) -> ChaChaPoly.Nonce? {
        var bytes = Data(count: 4)
        bytes.append(le64(counter))
        return try? ChaChaPoly.Nonce(data: bytes)
    }

    static func seal(key: Data, counter: UInt64, plaintext: Data, aad: Data) -> Data? {
        guard let nonce = nonce(counter: counter),
              let box = try? ChaChaPoly.seal(plaintext, using: SymmetricKey(data: key), nonce: nonce, authenticating: aad) else {
            return nil
        }
        return box.ciphertext + box.tag
    }

    static func open(key: Data, counter: UInt64, sealed: Data, aad: Data) -> Data? {
        guard sealed.count >= 16, let nonce = nonce(counter: counter) else { return nil }
        let ciphertext = sealed.prefix(sealed.count - 16)
        let tag = sealed.suffix(16)
        guard let box = try? ChaChaPoly.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag) else { return nil }
        return try? ChaChaPoly.open(box, using: SymmetricKey(data: key), authenticating: aad)
    }

    // WireGuard KDF：HKDF 形状，哈希为 BLAKE2s。
    private static func kdf1(_ key: Data, _ input: Data) -> Data {
        let temp = BLAKE2s.hmac(key: key, parts: [input])
        return BLAKE2s.hmac(key: temp, parts: [Data([1])])
    }

    private static func kdf2(_ key: Data, _ input: Data) -> (Data, Data) {
        let temp = BLAKE2s.hmac(key: key, parts: [input])
        let first = BLAKE2s.hmac(key: temp, parts: [Data([1])])
        let second = BLAKE2s.hmac(key: temp, parts: [first, Data([2])])
        return (first, second)
    }

    private static func kdf3(_ key: Data, _ input: Data) -> (Data, Data, Data) {
        let temp = BLAKE2s.hmac(key: key, parts: [input])
        let first = BLAKE2s.hmac(key: temp, parts: [Data([1])])
        let second = BLAKE2s.hmac(key: temp, parts: [first, Data([2])])
        let third = BLAKE2s.hmac(key: temp, parts: [second, Data([3])])
        return (first, second, third)
    }

    /// TAI64N：8 字节秒（0x400000000000000a + Unix 秒）+ 4 字节纳秒，均大端。
    static func tai64n(now: Date) -> Data {
        let interval = now.timeIntervalSince1970
        let seconds = UInt64(max(0, interval))
        let nanos = UInt32(max(0, (interval - Double(seconds)) * 1_000_000_000))
        var out = Data()
        var taiSeconds = (UInt64(0x4000_0000_0000_000A) + seconds).bigEndian
        withUnsafeBytes(of: &taiSeconds) { out.append(contentsOf: $0) }
        var taiNanos = nanos.bigEndian
        withUnsafeBytes(of: &taiNanos) { out.append(contentsOf: $0) }
        return out
    }

    // MARK: - Byte helpers

    private static func le32(_ value: UInt32) -> Data {
        var le = value.littleEndian
        return withUnsafeBytes(of: &le) { Data($0) }
    }

    private static func le64(_ value: UInt64) -> Data {
        var le = value.littleEndian
        return withUnsafeBytes(of: &le) { Data($0) }
    }

    private static func u32LE(_ bytes: [UInt8], at offset: Int) -> UInt32 {
        UInt32(bytes[offset])
            | (UInt32(bytes[offset + 1]) << 8)
            | (UInt32(bytes[offset + 2]) << 16)
            | (UInt32(bytes[offset + 3]) << 24)
    }

    private static func u64LE(_ bytes: [UInt8], at offset: Int) -> UInt64 {
        var value: UInt64 = 0
        for i in 0..<8 {
            value |= UInt64(bytes[offset + i]) << (8 * i)
        }
        return value
    }
}
