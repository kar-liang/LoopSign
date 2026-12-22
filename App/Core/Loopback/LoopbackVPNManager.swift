import Foundation
import Observation

/// 回环隧道状态与内置 WireGuard 应答器管理。
///
/// 0.4.0 起 LoopSign 内置 WireGuard 应答端（127.0.0.1:51820）：官方
/// WireGuard App 用 Loopback.conf 建隧道，环签应答握手并反射数据包，
/// App 仍连接 10.7.0.1:49152 访问设备服务。外部软件（LocalDevVPN /
/// StosVPN）建的隧道同样可用，保留作备选。
///
/// 隧道是否就绪最终以 TCP 探测 10.7.0.1:49152 为准：能连上 = 就绪；
/// 应答器状态（本 App 应答 / 其他 App 应答 / 未运行）只用于引导文案，
/// 端口被其他 App 占住时隧道可能照样可用，不能误报未就绪。
@MainActor
@Observable
final class LoopbackVPNManager {
    enum TunnelStatus: String {
        case unknown, disconnected, connecting, connected, reasserting, disconnecting, invalid

        var isBusy: Bool { self == .connecting || self == .reasserting || self == .disconnecting }
        var isConnected: Bool { self == .connected }
    }

    /// 内置应答器服务（设置页直接观察它的状态与统计）。
    let responder = WireGuardResponderService()

    private(set) var status: TunnelStatus = .unknown
    private(set) var configured = true
    private(set) var lastError: String?
    private(set) var stats: LoopbackStats?
    private(set) var lastProbe: LoopbackProbeResult?
    private(set) var lastProbeAt: Date?
    /// utun 上的 10.7.x 接口地址（快速状态信号，无隧道时为 nil）。
    private(set) var interfaceAddress: String?

    private var probing = false

    /// 确保内置应答器在跑（幂等）。回前台 / BGTask 唤醒时传
    /// `forceRebind: true` 重绑端口，确认 51820 真在手里。
    func ensureResponderRunning(forceRebind: Bool = false) {
        responder.ensureRunning(forceRebind: forceRebind)
    }

    /// 手动停止内置应答器并让出 51820（设置页开关）。
    func stopResponder() {
        responder.stop()
    }

    /// 启动应答器并探测隧道是否就绪（结果写入 status）。
    func refresh(forceRebindResponder: Bool = false) async {
        guard !probing else { return }
        probing = true
        defer { probing = false }
        // 手动停止后普通 refresh 不擅自重启；启动/前台/续签入口会显式
        // ensureResponderRunning。forceRebind 是显式要求，照常启动。
        if forceRebindResponder || responder.state != .stopped {
            responder.ensureRunning(forceRebind: forceRebindResponder)
            await responder.waitUntilSettled()
        }
        if status != .connected { status = .connecting }
        interfaceAddress = LoopbackDiagnostics.loopbackInterfaceAddress()
        let result = await LoopbackDiagnostics.probe()
        lastProbe = result
        lastProbeAt = Date()
        status = result.reachable ? .connected : .disconnected
        lastError = result.reachable ? nil : notReadyMessage
        updateStats()
    }

    /// 兼容旧接口：启动内置应答器并探测。WireGuard 隧道本身的开关
    /// 在官方 WireGuard App 里，本 App 无法代开。
    func connect() async {
        responder.ensureRunning()
        await refresh()
    }

    /// 兼容旧接口：停止内置应答器，再探测外部隧道是否还在。
    func disconnect() async {
        responder.stop()
        status = .disconnecting
        await probeOnly()
    }

    func removeConfiguration() async {
        await refresh()
    }

    /// 把应答器统计映射到旧的 LoopbackStats 形状（诊断用）。
    func fetchStats() async {
        updateStats()
    }

    // MARK: - Private

    private func probeOnly() async {
        guard !probing else { return }
        probing = true
        defer { probing = false }
        interfaceAddress = LoopbackDiagnostics.loopbackInterfaceAddress()
        let result = await LoopbackDiagnostics.probe()
        lastProbe = result
        lastProbeAt = Date()
        status = result.reachable ? .connected : .disconnected
        lastError = result.reachable ? nil : notReadyMessage
        updateStats()
    }

    private var notReadyMessage: String {
        switch responder.state {
        case .listening:
            return "环签应答器已在 127.0.0.1:51820 应答，但隧道未连通：请在官方 WireGuard App 打开 Loopback 隧道（未导入可到设置页分享 Loopback.conf），或连接 LocalDevVPN 后再检测。"
        case .portHeldByOther:
            return "51820 正由其他 App 应答，环签重试接管中；隧道仍未连通，请确认 WireGuard 的 Loopback 隧道已打开，或连接 LocalDevVPN 后再检测。"
        case .stopped:
            return "内置应答器已停止：请在设置页重新开启，或连接 LocalDevVPN（或 StosVPN）后再检测。"
        case .starting:
            return "应答器启动中，请稍后再检测；也请确认 WireGuard 的 Loopback 隧道已打开。"
        case .failed(let reason):
            return "内置应答器启动失败（\(reason)）：可连接 LocalDevVPN（或 StosVPN）作为备选，再回到环签检测。"
        }
    }

    private func updateStats() {
        let snapshot = responder.snapshot
        stats = LoopbackStats(
            activeConnections: snapshot.state.isListening ? 1 : 0,
            totalConnections: snapshot.handshakeCount,
            bytesToDevice: 0,
            bytesFromDevice: 0,
            droppedPackets: 0,
            startedAt: snapshot.listeningSince
        )
    }
}
