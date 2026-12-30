import Foundation
import Darwin

/// 免回环直连本机设备服务（0.4.1 实验路线）。
///
/// 思路出处：zhosix 的 ldprobe 研究（AGPL-3.0，https://github.com/zhosix/ldprobe）
/// 与其 SideKite 传输——只借机制思路，本文件为独立实现，未复制其代码。
/// 机制：双栈 socket 上用 IPv4-mapped IPv6 目的地址（::ffff:<本机接口 IPv4>），
/// 绑 IPV6_BOUND_IF=lo0 绕过沙盒对本地端口的规则，源地址取本机接口地址，
/// 使连接在本机投递到 lockdownd/remoted 的监听端口，不占 VPN 位。
/// ldprobe 只证明了 lockdownd 62078 可达；环签控制通道走 49152。
/// 0.4.1 真机结论：49152 直连 TCP 能通，但 remotepairingd 做本机来源检查，
/// 控制通道握手即被重置（errno=54，Rejecting control channel connection
/// originating from local machine）。故直连只作先行尝试，建连或握手任一
/// 失败都回退回环重试一次（见 DeviceTransport），且回退后记住路线，
/// 后续出站（隧道端口等）直接走回环，不再反复打直连。
enum DirectDeviceTransport {

    /// 一个可作直连源/目的的本机 IPv4 接口。
    struct InterfaceCandidate: Equatable {
        var name: String
        var address: String
        var flags: Int32

        /// 排序权重：en0（Wi-Fi）优先，bridge100（个人热点）次之，其余 en/bridge 垫后。
        var rank: Int {
            if name == "en0" { return 0 }
            if name == "bridge100" { return 1 }
            if name.hasPrefix("en") { return 2 }
            if name.hasPrefix("bridge") { return 3 }
            return 4
        }
    }

    /// 纯逻辑：从原始接口列表筛出可用候选并排序。
    /// 排除 lo0、utun*（避免绕回 Loon 等 VPN）、pdp_ip*（蜂窝点对点，不本地投递）、
    /// awdl/llw 等非 en/bridge 接口；要求 IFF_UP、非 loopback、非 point-to-point，
    /// 地址非 0.0.0.0 / 169.254 链路本地。纯蜂窝无热点时结果为空，调用方自动回退回环。
    static func candidates(from raw: [InterfaceCandidate]) -> [InterfaceCandidate] {
        raw.filter { candidate in
            guard candidate.name.hasPrefix("en") || candidate.name.hasPrefix("bridge") else { return false }
            guard candidate.flags & IFF_UP != 0 else { return false }
            guard candidate.flags & IFF_LOOPBACK == 0 else { return false }
            guard candidate.flags & IFF_POINTOPOINT == 0 else { return false }
            guard candidate.address != "0.0.0.0", !candidate.address.hasPrefix("169.254.") else { return false }
            return true
        }
        .sorted { ($0.rank, $0.name) < ($1.rank, $1.name) }
    }

    /// 枚举本机 IPv4 接口并筛出直连候选（已排序）。
    static func localCandidates() -> [InterfaceCandidate] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(head) }
        var raw: [InterfaceCandidate] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let current = cursor {
            let entry = current.pointee
            cursor = entry.ifa_next
            guard let addr = entry.ifa_addr, addr.pointee.sa_family == sa_family_t(AF_INET) else { continue }
            var sin = sockaddr_in()
            memcpy(&sin, addr, MemoryLayout<sockaddr_in>.size)
            var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            var inAddr = sin.sin_addr
            guard inet_ntop(AF_INET, &inAddr, &buffer, socklen_t(INET_ADDRSTRLEN)) != nil else { continue }
            raw.append(InterfaceCandidate(
                name: String(cString: entry.ifa_name),
                address: String(cString: buffer),
                flags: Int32(entry.ifa_flags)))
        }
        return candidates(from: raw)
    }

    enum DirectError: LocalizedError {
        case noInterface
        case failed(String)
        var errorDescription: String? {
            switch self {
            case .noInterface: return "无可用本地接口（纯蜂窝/飞行模式），直连不可用"
            case .failed(let reason): return reason
            }
        }
    }

    /// 依次按候选接口直连本机 port，任一成功返回流；全部失败抛最后一个错误。
    static func connect(port: UInt16, timeout: TimeInterval = 2.5) async throws -> ByteStream {
        let candidates = localCandidates()
        guard !candidates.isEmpty else { throw DirectError.noInterface }
        var lastError: Error = DirectError.noInterface
        for candidate in candidates {
            do {
                let stream = try await connect(candidate: candidate, port: port, timeout: timeout)
                AppLog.info("install", "直连成功：\(candidate.name) \(candidate.address):\(port)（免回环）")
                return stream
            } catch {
                lastError = error
                AppLog.warn("install", "直连失败：\(candidate.name) \(candidate.address):\(port) \(error.localizedDescription)")
            }
        }
        throw lastError
    }

    /// 探针结果缓存（60s）：refresh 频繁调用时不反复打 49152，
    /// 避免每次状态刷新都触发一次本机来源拒绝、刷日志。
    private static let probeCacheLock = NSLock()
    private static var probeCache: (at: Date, port: UInt16, reachable: Bool, detail: String)?

    /// 直连探针：能连上即关，只判 TCP 可达（诊断用；TCP 通不代表握手能过，
    /// 49152 的本机来源检查在握手阶段才重置）。结果缓存 60 秒。
    static func probe(port: UInt16, timeout: TimeInterval = 2.0) async -> (reachable: Bool, detail: String) {
        probeCacheLock.lock()
        if let cache = probeCache, cache.port == port,
           Date().timeIntervalSince(cache.at) < 60 {
            probeCacheLock.unlock()
            return (cache.reachable, cache.detail)
        }
        probeCacheLock.unlock()
        let start = Date()
        let result: (reachable: Bool, detail: String)
        do {
            let stream = try await connect(port: port, timeout: timeout)
            stream.close()
            let ms = Int(Date().timeIntervalSince(start) * 1000)
            result = (true, "已连通 · \(ms) ms")
        } catch {
            result = (false, error.localizedDescription)
        }
        probeCacheLock.lock()
        probeCache = (Date(), port, result.reachable, result.detail)
        probeCacheLock.unlock()
        return result
    }

    private static func connect(candidate: InterfaceCandidate, port: UInt16,
                                timeout: TimeInterval) async throws -> ByteStream {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let fd = try openSocket(candidate: candidate, port: port, timeout: timeout)
                    continuation.resume(returning: FDByteStream(fd: fd))
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    /// 同步建连：双栈 socket → BOUND_IF=lo0 → 绑源地址 → 非阻塞 connect + poll。
    private static func openSocket(candidate: InterfaceCandidate, port: UInt16,
                                   timeout: TimeInterval) throws -> Int32 {
        let fd = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { throw DirectError.failed("socket 创建失败 errno=\(errno)") }
        func fail(_ message: String) -> DirectError {
            close(fd)
            return .failed(message)
        }
        var off: Int32 = 0
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, socklen_t(MemoryLayout<Int32>.size))
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))

        // 绑 lo0 绕过沙盒本地端口规则（ldprobe 机制核心）。
        var loIndex = if_nametoindex("lo0")
        if loIndex != 0 {
            setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &loIndex, socklen_t(MemoryLayout<UInt32>.size))
        }

        guard var source = mappedAddress(candidate.address, port: 0),
              var destination = mappedAddress(candidate.address, port: port) else {
            throw fail("接口地址解析失败：\(candidate.address)")
        }
        let bindResult = withUnsafePointer(to: &source) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        guard bindResult == 0 else { throw fail("绑源地址失败 errno=\(errno)") }

        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        let connectResult = withUnsafePointer(to: &destination) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        if connectResult != 0 {
            guard errno == EINPROGRESS else { throw fail("connect 失败 errno=\(errno)") }
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            let ready = poll(&pfd, 1, Int32(timeout * 1000))
            guard ready > 0 else { throw fail(ready == 0 ? "直连超时" : "poll 失败 errno=\(errno)") }
            var socketError: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &socketError, &length)
            guard socketError == 0 else { throw fail("直连被拒 errno=\(socketError)") }
        }
        _ = fcntl(fd, F_SETFL, flags)
        var tv = timeval(tv_sec: 60, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        return fd
    }

    /// ::ffff:a.b.c.d 形态的 sockaddr_in6。
    private static func mappedAddress(_ ipv4: String, port: UInt16) -> sockaddr_in6? {
        var inAddr = in_addr()
        guard inet_pton(AF_INET, ipv4, &inAddr) == 1 else { return nil }
        var addr = sockaddr_in6()
        addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        addr.sin6_family = sa_family_t(AF_INET6)
        addr.sin6_port = port.bigEndian
        withUnsafeMutableBytes(of: &addr.sin6_addr) { bytes in
            bytes[10] = 0xff
            bytes[11] = 0xff
            withUnsafeBytes(of: &inAddr) { source in
                for index in 0..<4 { bytes[12 + index] = source[index] }
            }
        }
        return addr
    }
}

/// BSD fd 字节流：阻塞读写跑在全局队列，close 幂等。
final class FDByteStream: ByteStream, @unchecked Sendable {
    private var fd: Int32
    private let lock = NSLock()

    init(fd: Int32) { self.fd = fd }

    func readExact(_ count: Int) async throws -> Data {
        var result = Data()
        while result.count < count {
            let chunk = try await readSome(max: count - result.count)
            result.append(chunk)
        }
        return result
    }

    func readSome(max: Int) async throws -> Data {
        let descriptor = currentFD()
        guard descriptor >= 0 else { throw ByteStreamError.closed }
        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                var buffer = [UInt8](repeating: 0, count: max)
                let received = recv(descriptor, &buffer, max, 0)
                if received > 0 {
                    continuation.resume(returning: Data(buffer.prefix(received)))
                } else if received == 0 {
                    continuation.resume(throwing: ByteStreamError.closed)
                } else if errno == EAGAIN || errno == EWOULDBLOCK {
                    continuation.resume(throwing: ByteStreamError.timeout)
                } else {
                    continuation.resume(throwing: ByteStreamError.io("recv 失败 errno=\(errno)"))
                }
            }
        }
    }

    func write(_ data: Data) async throws {
        let descriptor = currentFD()
        guard descriptor >= 0 else { throw ByteStreamError.closed }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            DispatchQueue.global(qos: .userInitiated).async {
                var sent = 0
                let bytes = [UInt8](data)
                while sent < bytes.count {
                    let written = bytes.withUnsafeBufferPointer {
                        send(descriptor, $0.baseAddress!.advanced(by: sent), bytes.count - sent, 0)
                    }
                    if written > 0 {
                        sent += written
                    } else if errno == EAGAIN || errno == EWOULDBLOCK {
                        continuation.resume(throwing: ByteStreamError.timeout)
                        return
                    } else {
                        continuation.resume(throwing: ByteStreamError.io("send 失败 errno=\(errno)"))
                        return
                    }
                }
                continuation.resume()
            }
        }
    }

    func close() {
        lock.lock()
        let descriptor = fd
        fd = -1
        lock.unlock()
        if descriptor >= 0 {
            shutdown(descriptor, SHUT_RDWR)
            Darwin.close(descriptor)
        }
    }

    private func currentFD() -> Int32 {
        lock.lock()
        defer { lock.unlock() }
        return fd
    }
}

/// 设备出站连接入口（收敛点）：直连优先，建连或握手失败回环兜底（10.7.0.1）。
///
/// 0.4.2 回退逻辑（真机结论见文件头）：49152 直连 TCP 通但握手被
/// remotepairingd 本机来源检查重置，只在建连失败时回退不够——握手失败
/// 同样要回退回环重试一次；回环 VPN 未开时先经 prepareLoopback 拉起
/// 内置 PacketTunnel 再重试。只回退一次，防无限重试。
/// 路线粘性：一次回退成功/失败后记住回环路线，本进程后续出站
/// （createListener 隧道端口等）直接走回环，避免直连先消耗掉
/// 一次性 listener 再回退无路可走，也不再反复打直连刷重置日志。
enum DeviceTransport {
    enum Route: String {
        case direct = "直连（免回环）"
        case loopback = "回环隧道"
    }

    /// 失败发生在哪一阶段（回退决策用）。
    enum FailureStage {
        case directConnect
        case directHandshake
        case loopback
    }

    /// 纯逻辑回退决策：直连可达走直连，否则回环。
    static func route(directReachable: Bool) -> Route {
        directReachable ? .direct : .loopback
    }

    /// 纯逻辑：直连建连/握手失败且尚未回退过才回退；回环阶段失败不再重试。
    static func shouldFallback(stage: FailureStage, alreadyFellBack: Bool) -> Bool {
        stage != .loopback && !alreadyFellBack
    }

    // MARK: - 路线记忆

    private static let routeLock = NSLock()
    private static var rememberedRoute: Route?

    /// 本进程已定的路线（nil 表示尚未定，先试直连）。
    static var preferredRoute: Route? {
        routeLock.lock()
        defer { routeLock.unlock() }
        return rememberedRoute
    }

    static func remember(_ route: Route) {
        routeLock.lock()
        rememberedRoute = route
        routeLock.unlock()
    }

    /// 仅测试用：清掉路线记忆。
    static func resetRouteMemoryForTests() {
        routeLock.lock()
        rememberedRoute = nil
        routeLock.unlock()
    }

    // MARK: - 连接入口

    /// 只建连（无握手验证）：沿用已定路线；未定路线时直连优先、失败回环。
    static func connect(port: UInt16, timeout: TimeInterval = 10,
                        prepareLoopback: @escaping () async -> Void = {}) async throws -> ByteStream {
        try await connectWithHandshake(port: port, timeout: timeout,
                                       prepareLoopback: prepareLoopback) { $0 }
    }

    /// 建连 + 握手一体：直连握手失败（如 49152 本机来源重置）自动
    /// 拉起回环并重试一次。handshake 拿到流后完成协议握手并返回结果对象；
    /// 握手抛错时本函数负责关流。prepareLoopback 在回退走回环前调用
    /// （回环 VPN 未开时拉起内置 PacketTunnel），默认不做事。
    static func connectWithHandshake<T>(port: UInt16, timeout: TimeInterval = 10,
                                        prepareLoopback: @escaping () async -> Void = {},
                                        handshake: @escaping (ByteStream) async throws -> T) async throws -> T {
        if preferredRoute == .loopback {
            await prepareLoopback()
            let stream = try await NWByteStream.connect(host: LoopbackConstants.gateway,
                                                        port: port, timeout: timeout)
            do {
                return try await handshake(stream)
            } catch {
                stream.close()
                throw error
            }
        }
        return try await attemptWithFallback(
            direct: { try await DirectDeviceTransport.connect(port: port) },
            prepareLoopback: prepareLoopback,
            loopback: {
                try await NWByteStream.connect(host: LoopbackConstants.gateway,
                                               port: port, timeout: timeout)
            },
            handshake: handshake)
    }

    /// 回退编排（注入式，便于单测）：直连建连/握手任一失败 → 记住回环路线 →
    /// prepareLoopback → 回环建连+握手重试一次；回环再失败原样抛错，不再重试。
    static func attemptWithFallback<T>(direct: () async throws -> ByteStream,
                                       prepareLoopback: () async -> Void,
                                       loopback: () async throws -> ByteStream,
                                       handshake: (ByteStream) async throws -> T) async throws -> T {
        var stage = FailureStage.directConnect
        do {
            let stream = try await direct()
            stage = .directHandshake
            do {
                let value = try await handshake(stream)
                remember(.direct)
                return value
            } catch {
                stream.close()
                throw error
            }
        } catch {
            guard shouldFallback(stage: stage, alreadyFellBack: false) else { throw error }
            let reason = stage == .directHandshake ? "直连握手失败" : "直连建连失败"
            AppLog.warn("install", "\(reason)（\(error.localizedDescription)），回退回环重试一次")
            remember(.loopback)
            await prepareLoopback()
            let stream = try await loopback()
            do {
                let value = try await handshake(stream)
                AppLog.info("install", "回环重试成功，路线：回环隧道")
                return value
            } catch {
                stream.close()
                throw error
            }
        }
    }
}
