import Darwin
import Foundation
import Observation

/// 内置 WireGuard 应答器的 UDP 服务层：监听 `127.0.0.1:51820`，
/// 把数据报交给纯协议核心 `WireGuardResponder`，再把回包发回发送方。
///
/// 策略（Yuan 2026-12-22 确认）：不用考虑 SideStore 共存，应答器优先占住
/// 51820；端口被占时每 700ms 重试接管，后台无任务时也不主动让端口。
/// 手动停止只通过设置页开关（`stop()`），进后台不自动停。
@MainActor
@Observable
final class WireGuardResponderService {
    enum State: Equatable {
        case stopped
        case starting
        case listening
        /// 51820 正被其他 App 占用，正在每 700ms 重试接管。
        /// 此时隧道可能正由对方应答、同样可用，不能直接判定隧道未就绪。
        case portHeldByOther
        case failed(String)

        var isListening: Bool { self == .listening }

        var summary: String {
            switch self {
            case .stopped: return "应答器已停止"
            case .starting: return "应答器启动中"
            case .listening: return "环签应答中（127.0.0.1:51820）"
            case .portHeldByOther: return "51820 正由其他 App 应答，环签重试接管中"
            case .failed(let reason): return "应答器启动失败：\(reason)"
            }
        }
    }

    struct Snapshot: Equatable {
        var state: State = .stopped
        var handshakeCount = 0
        var reflectedPacketCount = 0
        var lastReflectedAt: Date?
        var listeningSince: Date?
    }

    private(set) var snapshot = Snapshot()
    var state: State { snapshot.state }

    private let engine: SocketEngine

    init(port: UInt16 = WireGuardLoopbackConfig.port,
         responder: WireGuardResponder = WireGuardResponder()) {
        self.engine = SocketEngine(port: port, responder: responder)
        engine.onSnapshot = { [weak self] snapshot in
            Task { @MainActor [weak self] in
                guard let self, self.snapshot != snapshot else { return }
                self.snapshot = snapshot
            }
        }
    }

    /// 幂等启动。`forceRebind` 用于回前台 / BGTask 续签唤醒：
    /// 进程挂起期间 socket 可能已被系统回收或端口已被别人占走，
    /// 关掉旧 socket 重新 bind 才能确认端口真在手里。
    func ensureRunning(forceRebind: Bool = false) {
        if snapshot.state == .stopped {
            snapshot.state = .starting
        } else if case .failed = snapshot.state {
            // 失败后重试已在队列里排着；标记 starting 让 waitUntilSettled
            // 等这次重试落定，而不是立刻拿旧失败状态去探测。
            snapshot.state = .starting
        }
        engine.ensureRunning(forceRebind: forceRebind)
    }

    /// 手动停止并让出端口（设置页开关）。之后 `ensureRunning()` 可重新启动。
    func stop() {
        engine.stop()
    }

    /// 等状态落定（listening / portHeldByOther / failed），超时返回当前状态。
    /// 续签与探测前用它避免 socket 还没绑好就去探测隧道。
    @discardableResult
    func waitUntilSettled(timeout: TimeInterval = 1.2) async -> State {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            switch snapshot.state {
            case .listening, .portHeldByOther, .failed, .stopped:
                return snapshot.state
            case .starting:
                try? await Task.sleep(nanoseconds: 50_000_000)
            }
        }
        return snapshot.state
    }

    /// 只接受 loopback 来源（127.0.0.0/8）。入参为网络字节序的 s_addr。
    nonisolated static func isLoopbackAddress(networkOrderAddress: UInt32) -> Bool {
        // 网络序下首字节是最低地址字节：127.x.x.x 的 s_addr 低 8 位为 127。
        UInt8(truncatingIfNeeded: networkOrderAddress) == 127
    }

    /// 端口被占时的接管重试间隔。
    nonisolated static let takeoverRetryDelay: TimeInterval = 0.7
}

/// socket 引擎：所有可变状态只在串行队列上访问，协议核心也只在该队列调用。
private final class SocketEngine: @unchecked Sendable {
    var onSnapshot: ((WireGuardResponderService.Snapshot) -> Void)?

    private let port: UInt16
    private let responder: WireGuardResponder
    private let queue = DispatchQueue(label: "com.loopsign.wireguard.responder")

    // 以下状态只在 queue 上读写。
    private var desiredRunning = false
    private var socketFD: Int32 = -1
    private var readSource: DispatchSourceRead?
    private var retryWorkItem: DispatchWorkItem?
    private var snapshot = WireGuardResponderService.Snapshot()

    init(port: UInt16, responder: WireGuardResponder) {
        self.port = port
        self.responder = responder
    }

    func ensureRunning(forceRebind: Bool) {
        queue.async { [self] in
            desiredRunning = true
            if forceRebind {
                closeSocketLocked()
            }
            startLocked()
        }
    }

    func stop() {
        queue.async { [self] in
            desiredRunning = false
            retryWorkItem?.cancel()
            retryWorkItem = nil
            closeSocketLocked()
            snapshot.state = .stopped
            snapshot.listeningSince = nil
            publishLocked()
        }
    }

    // MARK: - Queue-confined

    private func startLocked() {
        guard desiredRunning, socketFD < 0 else { return }
        retryWorkItem?.cancel()
        retryWorkItem = nil

        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else {
            failLocked(errno: errno)
            return
        }
        var noSigPipe: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        // 注意：不设 SO_REUSEADDR。UDP 下它可能让两个进程同时绑住同一端口，
        // 那样既抢不到包也检测不出端口被占，接管重试就失去意义。

        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr = in_addr(s_addr: UInt32(0x7F00_0001).bigEndian) // 127.0.0.1，只绑回环

        let bindResult = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindResult == 0 else {
            let code = errno
            close(fd)
            if code == EADDRINUSE {
                snapshot.state = .portHeldByOther
                snapshot.listeningSince = nil
                publishLocked()
                scheduleRetryLocked()
            } else {
                failLocked(errno: code)
            }
            return
        }

        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }

        socketFD = fd
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [weak self] in
            self?.receiveAvailableLocked()
        }
        // 不用 cancel handler 关 fd：它异步在同一队列执行，
        // forceRebind 时新 socket 可能复用同一 fd 号，会被误关。
        // 关闭统一在 closeSocketLocked 里同步做（队列互斥保证安全）。
        readSource = source
        source.resume()

        snapshot.state = .listening
        snapshot.listeningSince = Date()
        publishLocked()
        AppLog.info("wireguard", "应答器已监听 127.0.0.1:\(port)")
    }

    private func failLocked(errno code: Int32) {
        snapshot.state = .failed(String(cString: strerror(code)))
        snapshot.listeningSince = nil
        publishLocked()
        AppLog.warn("wireguard", "应答器 bind 127.0.0.1:\(port) 失败 errno=\(code)")
        // 失败也按接管节奏重试：进程挂起恢复、端口释放等瞬时问题能自愈。
        scheduleRetryLocked()
    }

    private func scheduleRetryLocked() {
        guard desiredRunning else { return }
        retryWorkItem?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.queue.async { self.startLocked() }
        }
        retryWorkItem = work
        queue.asyncAfter(deadline: .now() + WireGuardResponderService.takeoverRetryDelay, execute: work)
    }

    private func closeSocketLocked() {
        if let readSource {
            readSource.setEventHandler(handler: nil)
            readSource.cancel()
            self.readSource = nil
        }
        if socketFD >= 0 {
            close(socketFD)
        }
        socketFD = -1
    }

    private func receiveAvailableLocked() {
        guard socketFD >= 0 else { return }
        var buffer = [UInt8](repeating: 0, count: 65_535)
        // 单次事件最多处理 64 个包，避免洪泛时饿死队列上的启停操作；
        // 剩余数据会再次触发可读事件。
        for _ in 0..<64 {
            var sender = sockaddr_in()
            var senderLength = socklen_t(MemoryLayout<sockaddr_in>.size)
            let received = withUnsafeMutablePointer(to: &sender) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    recvfrom(socketFD, &buffer, buffer.count, 0, $0, &senderLength)
                }
            }
            if received < 0 {
                if errno == EAGAIN || errno == EWOULDBLOCK { return }
                if errno == EINTR { continue }
                return
            }
            guard sender.sin_family == sa_family_t(AF_INET),
                  WireGuardResponderService.isLoopbackAddress(networkOrderAddress: sender.sin_addr.s_addr)
            else { continue }

            let datagram = Data(buffer[0..<received])
            guard let reply = responder.handle(datagram) else {
                publishStatsLocked()
                continue
            }
            reply.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                withUnsafePointer(to: &sender) { pointer in
                    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        _ = sendto(socketFD, base, reply.count, 0, $0, senderLength)
                    }
                }
            }
            publishStatsLocked()
        }
    }

    private func publishStatsLocked() {
        let handshakes = responder.handshakeCount
        let reflected = responder.reflectedPacketCount
        let last = responder.lastReflectedAt
        guard snapshot.handshakeCount != handshakes
                || snapshot.reflectedPacketCount != reflected
                || snapshot.lastReflectedAt != last else { return }
        snapshot.handshakeCount = handshakes
        snapshot.reflectedPacketCount = reflected
        snapshot.lastReflectedAt = last
        publishLocked()
    }

    private func publishLocked() {
        onSnapshot?(snapshot)
    }
}
