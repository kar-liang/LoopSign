import Foundation
import Observation

/// 外部回环隧道状态监测：LoopSign 不再内置 VPN 扩展，隧道由 LocalDevVPN / StosVPN 等
/// 外部软件提供。状态通过 TCP 探测 10.7.0.1:49152（RSD 端口）得出：
/// 能连上 = 隧道已就绪且设备服务可达；连不上 = 提示用户先连接外部 VPN。
@MainActor
@Observable
final class LoopbackVPNManager {
    enum TunnelStatus: String {
        case unknown, disconnected, connecting, connected, reasserting, disconnecting, invalid

        var isBusy: Bool { self == .connecting || self == .reasserting || self == .disconnecting }
        var isConnected: Bool { self == .connected }
    }

    private(set) var status: TunnelStatus = .unknown
    private(set) var configured = true
    private(set) var lastError: String?
    private(set) var stats: LoopbackStats?
    private(set) var lastProbe: LoopbackProbeResult?
    private(set) var lastProbeAt: Date?

    private var probing = false

    /// 探测外部隧道是否就绪（结果写入 status）。
    func refresh() async {
        guard !probing else { return }
        probing = true
        if status != .connected { status = .connecting }
        let result = await LoopbackDiagnostics.probe()
        lastProbe = result
        lastProbeAt = Date()
        status = result.reachable ? .connected : .disconnected
        lastError = result.reachable ? nil : "外部回环隧道未就绪：请先打开 LocalDevVPN（或 StosVPN）并连接，再回到回环签。"
        probing = false
    }

    /// 兼容旧接口：外部隧道无法由本 App 拉起，这里只做一次探测并给出引导。
    func connect() async {
        await refresh()
    }

    /// 兼容旧接口：外部隧道的开关在 VPN 软件里，本 App 不代管。
    func disconnect() async {
        lastError = "回环隧道由外部 VPN 软件管理，请在 LocalDevVPN（或 StosVPN）中断开。"
        await refresh()
    }

    func removeConfiguration() async {
        await refresh()
    }

    /// 兼容旧接口：外部隧道没有本 App 的中继统计。
    func fetchStats() async {
        stats = nil
    }
}
