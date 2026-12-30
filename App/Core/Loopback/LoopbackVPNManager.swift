import Foundation
import NetworkExtension
import Observation

/// 回环隧道管理：优先内置 PacketTunnel 扩展（包反射，见 LoopbackExtension），
/// 外部 LocalDevVPN / StosVPN 仍可作备选。两者都把 10.7.0.1 落回本机，
/// 就绪判定统一靠 TCP 探测 10.7.0.1:49152（RSD 端口）。
///
/// 内置回环需要签名带 packet-tunnel-provider entitlement（付费/企业证书）；
/// 免费 Apple ID 签名无法启用，此时引导用户改用外部回环。
/// 启停方式参考 soci-art/3uFPSync-iOS（MIT，Copyright (c) 2026 Grace (soci-art)）。
@MainActor
@Observable
final class LoopbackVPNManager {
    enum TunnelStatus: String {
        case unknown, disconnected, connecting, connected, reasserting, disconnecting, invalid

        var isBusy: Bool { self == .connecting || self == .reasserting || self == .disconnecting }
        var isConnected: Bool { self == .connected }
    }

    /// 当前设备链路由谁提供（探测连通时判定）：直连优先，回环兜底。
    enum Source {
        case none, direct, builtIn, external
    }

    private(set) var status: TunnelStatus = .unknown
    private(set) var source: Source = .none
    /// 内置隧道配置是否已写入系统（首次开启需用户在系统弹窗里允许）。
    private(set) var configured = false
    /// 内置扩展是否随包存在（精简包/签名工具删扩展时为 false，隐藏入口）。
    private(set) var isBundled = false
    /// 内置隧道本身是否处于已连接（区别于外部隧道提供的连通）。
    private(set) var builtInActive = false
    private(set) var lastError: String?
    private(set) var stats: LoopbackStats?
    private(set) var lastProbe: LoopbackProbeResult?
    private(set) var lastProbeAt: Date?
    /// 直连探测详情（成功为耗时，失败为原因），诊断可见。
    private(set) var directProbeDetail: String?

    private var manager: NETunnelProviderManager?
    private var probing = false
    private var statusObserver: NSObjectProtocol?

    private static let description = "环签内置回环"
    private static let enabledKey = "builtInLoopbackEnabled"

    /// 用户是否开启过内置回环（续签时据此自动拉起；手动关闭后不再自动拉）。
    var userEnabled: Bool {
        get { UserDefaults.standard.bool(forKey: Self.enabledKey) }
        set { UserDefaults.standard.set(newValue, forKey: Self.enabledKey) }
    }

    init() {
        isBundled = Self.extensionBundleURL != nil
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] note in
            guard let connection = note.object as? NEVPNConnection else { return }
            Task { @MainActor [weak self] in
                guard let self, connection === self.manager?.connection else { return }
                self.builtInActive = connection.status == .connected
                if connection.status == .connected || connection.status == .disconnected {
                    await self.refresh()
                }
            }
        }
    }

    // MARK: - 扩展定位

    /// 嵌入的 appex 路径；签名工具可能改写 Bundle ID，故运行时动态读取。
    private static var extensionBundleURL: URL? {
        guard let plugIns = Bundle.main.builtInPlugInsURL else { return nil }
        let url = plugIns.appendingPathComponent("\(LoopbackConstants.tunnelExtensionName).appex")
        return FileManager.default.fileExists(atPath: url.path) ? url : nil
    }

    private var providerBundleID: String {
        if let url = Self.extensionBundleURL,
           let identifier = Bundle(url: url)?.bundleIdentifier {
            return identifier
        }
        return LoopbackConstants.tunnelBundleID
    }

    // MARK: - 状态探测

    /// 刷新内置配置状态并探测 10.7.0.1 是否可达（结果写入 status/source）。
    func refresh() async {
        guard !probing else { return }
        probing = true
        await loadManager()
        if status != .connected { status = .connecting }
        // 免回环直连优先：直连 49152 TCP 可达即就绪，不占 VPN 位。
        // 但直连握手已被系统拒绝并切回环后（路线记忆），不再反复探直连。
        let direct: (reachable: Bool, detail: String)
        if DeviceTransport.preferredRoute == .loopback {
            direct = (false, "直连握手已被系统拒绝（本机来源检查），已切回环")
        } else {
            direct = await DirectDeviceTransport.probe(port: LoopbackConstants.rsdPort)
        }
        directProbeDetail = direct.detail
        if direct.reachable {
            status = .connected
            source = .direct
            lastError = nil
            probing = false
            return
        }
        let result = await LoopbackDiagnostics.probe()
        lastProbe = result
        lastProbeAt = Date()
        if result.reachable {
            status = .connected
            source = builtInActive ? .builtIn : .external
            lastError = nil
        } else {
            status = .disconnected
            source = .none
            if lastError == nil {
                lastError = "直连与回环均未就绪（直连：\(direct.detail)）：连 Wi-Fi 或开个人热点后检测，或点「开启内置回环」/连接 LocalDevVPN 再检测。"
            }
        }
        probing = false
    }

    /// 只拾取已有配置，不创建（refresh 用，避免无谓触发系统弹窗）。
    private func loadManager() async {
        isBundled = Self.extensionBundleURL != nil
        guard isBundled,
              let managers = try? await NETunnelProviderManager.loadAllFromPreferences()
        else {
            configured = false
            builtInActive = false
            return
        }
        manager = managers.first { candidate in
            (candidate.protocolConfiguration as? NETunnelProviderProtocol)?
                .providerBundleIdentifier == providerBundleID
                || candidate.localizedDescription == Self.description
        }
        configured = manager != nil
        builtInActive = manager?.connection.status == .connected
    }

    // MARK: - 启停内置回环

    /// 开启内置回环：写配置（首次触发系统 VPN 授权弹窗）→ 启动 → 等待连通。
    func connect() async {
        guard isBundled else {
            lastError = "此安装包不含内置回环扩展，请改用 LocalDevVPN 等外部回环。"
            await refresh()
            return
        }
        lastError = nil
        status = .connecting
        do {
            let manager = try await configuredManager()
            if manager.connection.status != .connected,
               manager.connection.status != .connecting {
                try manager.connection.startVPNTunnel()
            }
            userEnabled = true
            // 等隧道起来（状态通知有约 1 秒延迟，轮询兜底）。
            for _ in 0..<16 {
                if manager.connection.status == .connected { break }
                try? await Task.sleep(for: .milliseconds(500))
            }
            builtInActive = manager.connection.status == .connected
            if !builtInActive {
                lastError = "内置回环启动失败：多半是签名缺少 Network Extension 权限"
                    + "（免费 Apple ID 无法启用），可改用 LocalDevVPN 等外部回环。"
            }
        } catch {
            lastError = "内置回环开启失败：\(error.localizedDescription)。"
                + "若签名不带 Network Extension 权限（免费 Apple ID），请改用外部回环。"
        }
        await refresh()
    }

    /// 关闭内置回环（外部隧道不受影响，探测仍可能显示就绪）。
    func disconnect() async {
        userEnabled = false
        await loadManager()
        if let connection = manager?.connection,
           connection.status == .connected || connection.status == .connecting {
            status = .disconnecting
            connection.stopVPNTunnel()
            try? await Task.sleep(for: .milliseconds(600))
        }
        lastError = nil
        await refresh()
    }

    /// 直连握手失败回退回环前的准备（0.4.2）：内置隧道已开或外部回环
    /// （LocalDevVPN 等）已通则不动；都未就绪时拉起内置 PacketTunnel，
    /// 避免回退连接对着未开的 VPN 超时。拉起失败只记日志，
    /// 后续回环连接的错误原样上抛。
    func prepareLoopbackForFallback() async {
        await loadManager()
        if builtInActive { return }
        let probe = await LoopbackDiagnostics.probe()
        if probe.reachable {
            AppLog.info("install", "回退回环：外部回环已就绪，不拉起内置隧道")
            return
        }
        guard isBundled else {
            AppLog.warn("install", "回退回环：无内置回环扩展且外部回环未通，请连接 LocalDevVPN 后重试")
            return
        }
        AppLog.info("install", "回退回环：VPN 未开，拉起内置 PacketTunnel")
        await connect()
    }

    /// 续签前确保回环就绪：已连通直接返回；用户开过内置回环则自动拉起一次。
    @discardableResult
    func ensureConnectedForRenewal() async -> Bool {
        await refresh()
        if status == .connected { return true }
        guard userEnabled, isBundled else { return false }
        await connect()
        return status == .connected
    }

    func removeConfiguration() async {
        await loadManager()
        userEnabled = false
        if let manager {
            manager.connection.stopVPNTunnel()
            try? await manager.removeFromPreferences()
            self.manager = nil
        }
        lastError = nil
        await refresh()
    }

    /// 取或建内置隧道配置并保存。save 后必须 load，否则启动会报配置无效。
    private func configuredManager() async throws -> NETunnelProviderManager {
        await loadManager()
        let manager = self.manager ?? NETunnelProviderManager()
        let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol)
            ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = providerBundleID
        // 回环无真服务端，serverAddress 只是 NEVPNProtocol 必填项。
        proto.serverAddress = LoopbackConstants.gateway
        manager.protocolConfiguration = proto
        manager.localizedDescription = Self.description
        manager.isEnabled = true
        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        self.manager = manager
        configured = true
        return manager
    }

    // MARK: - 统计

    /// 向扩展要反射计数（外部隧道时为空）。
    func fetchStats() async {
        await loadManager()
        guard builtInActive,
              let session = manager?.connection as? NETunnelProviderSession
        else {
            stats = nil
            return
        }
        // sendProviderMessage 是同步 throws + 回调，没有 async 版本，手动桥接。
        let data: Data? = await withCheckedContinuation { continuation in
            do {
                try session.sendProviderMessage(Data("stats".utf8)) { response in
                    continuation.resume(returning: response)
                }
            } catch {
                continuation.resume(returning: nil)
            }
        }
        stats = data.flatMap { try? JSONDecoder().decode(LoopbackStats.self, from: $0) }
    }
}
