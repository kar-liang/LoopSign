import Darwin
import Foundation
import Network

/// 回环链路探针结果。
struct LoopbackProbeResult: Equatable {
    enum Outcome: Equatable {
        case connected
        case refused
        case timeout
        case failed(String)
    }

    let outcome: Outcome
    let elapsedMilliseconds: Int
    /// 服务端主动发送的前若干字节（十六进制），用于识别对端服务。
    let bannerHex: String?

    var reachable: Bool { outcome == .connected }

    var summary: String {
        switch outcome {
        case .connected:
            if let bannerHex { return "已连通 · \(elapsedMilliseconds) ms · \(bannerHex)" }
            return "已连通 · \(elapsedMilliseconds) ms"
        case .refused: return "连接被拒绝（对端端口未监听）"
        case .timeout: return "超时（隧道未连通或数据未到达本机服务）"
        case .failed(let reason): return "失败：\(reason)"
        }
    }
}

/// 本地回环诊断：探测 `10.7.0.1:<port>` 是否能穿过隧道到达设备本机服务。
enum LoopbackDiagnostics {

    /// 系统接口里是否存在 10.7.0.0/24 的 utun 地址（WireGuard Loopback
    /// 接口是 10.7.0.10，外部隧道同网段）。这是快速状态信号，
    /// 最终就绪仍以 TCP 探测为准（接口在不等于对端服务可达）。
    static func loopbackInterfaceAddress() -> String? {
        var interfaces: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&interfaces) == 0, let first = interfaces else { return nil }
        defer { freeifaddrs(interfaces) }
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let current = cursor {
            defer { cursor = current.pointee.ifa_next }
            guard let address = current.pointee.ifa_addr,
                  address.pointee.sa_family == sa_family_t(AF_INET) else { continue }
            let ipv4 = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            let hostOrder = UInt32(bigEndian: ipv4.sin_addr.s_addr)
            guard isLoopbackTunnelAddress(hostOrderAddress: hostOrder) else { continue }
            return [24, 16, 8, 0].map { String(UInt8(truncatingIfNeeded: hostOrder >> $0)) }
                .joined(separator: ".")
        }
        return nil
    }

    /// 10.7.0.0/24 判定（入参主机字节序）。供单测。
    static func isLoopbackTunnelAddress(hostOrderAddress: UInt32) -> Bool {
        hostOrderAddress >> 8 == 0x0A07_00
    }

    static func probe(host: String = LoopbackConstants.gateway,
                      port: UInt16 = LoopbackConstants.rsdPort,
                      timeout: TimeInterval = 2.5) async -> LoopbackProbeResult {
        let start = Date()
        let queue = DispatchQueue(label: "com.loopsign.loopback.probe")
        let gate = ProbeGate()

        return await withCheckedContinuation { (continuation: CheckedContinuation<LoopbackProbeResult, Never>) in
            guard let nwPort = NWEndpoint.Port(rawValue: port) else {
                continuation.resume(returning: LoopbackProbeResult(outcome: .failed("无效端口"), elapsedMilliseconds: 0, bannerHex: nil))
                return
            }
            let connection = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)

            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    let ms = Int(Date().timeIntervalSince(start) * 1000)
                    connection.receive(minimumIncompleteLength: 1, maximumLength: 64) { data, _, _, _ in
                        let hex = data.map { bytes in bytes.prefix(24).map { String(format: "%02x", $0) }.joined(separator: " ") }
                        if gate.finish(LoopbackProbeResult(outcome: .connected, elapsedMilliseconds: ms, bannerHex: hex)) {
                            continuation.resume(returning: LoopbackProbeResult(outcome: .connected, elapsedMilliseconds: ms, bannerHex: hex))
                        }
                        connection.cancel()
                    }
                    // 部分服务（如 RSD）连接后不会主动发数据：短暂等待后按已连通返回
                    queue.asyncAfter(deadline: .now() + 0.35) {
                        if gate.finish(LoopbackProbeResult(outcome: .connected, elapsedMilliseconds: ms, bannerHex: nil)) {
                            continuation.resume(returning: LoopbackProbeResult(outcome: .connected, elapsedMilliseconds: ms, bannerHex: nil))
                        }
                        connection.cancel()
                    }
                case .waiting(let error):
                    let result = LoopbackProbeResult(outcome: classify(error), elapsedMilliseconds: Int(Date().timeIntervalSince(start) * 1000), bannerHex: nil)
                    if gate.finish(result) { continuation.resume(returning: result) }
                    connection.cancel()
                case .failed(let error):
                    let result = LoopbackProbeResult(outcome: classify(error), elapsedMilliseconds: Int(Date().timeIntervalSince(start) * 1000), bannerHex: nil)
                    if gate.finish(result) { continuation.resume(returning: result) }
                    connection.cancel()
                default:
                    break
                }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) {
                let result = LoopbackProbeResult(outcome: .timeout, elapsedMilliseconds: Int(timeout * 1000), bannerHex: nil)
                if gate.finish(result) { continuation.resume(returning: result) }
                connection.cancel()
            }
        }
    }

    private static func classify(_ error: NWError) -> LoopbackProbeResult.Outcome {
        switch error {
        case .posix(let code):
            if code == .ECONNREFUSED { return .refused }
            if code == .ETIMEDOUT { return .timeout }
            return .failed(String(cString: strerror(code.rawValue)))
        case .dns:
            return .failed("域名解析失败")
        default:
            return .failed(error.localizedDescription)
        }
    }
}

/// 保证 continuation 只被恢复一次。
private final class ProbeGate: @unchecked Sendable {
    private let lock = NSLock()
    private var finished = false

    func finish(_ result: LoopbackProbeResult) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if finished { return false }
        finished = true
        return true
    }
}
