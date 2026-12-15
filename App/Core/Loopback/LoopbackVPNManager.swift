import Foundation
import NetworkExtension
import Observation

/// 回环隧道生命周期管理：创建/保存 VPN 配置、连接、断开、读取扩展统计。
@MainActor
@Observable
final class LoopbackVPNManager {
    enum TunnelStatus: String {
        case unknown, disconnected, connecting, connected, reasserting, disconnecting, invalid

        var isBusy: Bool { self == .connecting || self == .reasserting || self == .disconnecting }
        var isConnected: Bool { self == .connected }
    }

    private(set) var status: TunnelStatus = .unknown
    private(set) var configured = false
    private(set) var lastError: String?
    private(set) var stats: LoopbackStats?

    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?

    init() {
        statusObserver = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange,
                                                                object: nil,
                                                                queue: .main) { [weak self] _ in
            Task { @MainActor in self?.syncStatus() }
        }
    }

    deinit {
        if let statusObserver { NotificationCenter.default.removeObserver(statusObserver) }
    }

    // MARK: - Query

    func refresh() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            manager = managers.first { candidate in
                (candidate.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == LoopbackConstants.tunnelBundleID
            }
            configured = manager != nil
            syncStatus()
        } catch {
            lastError = error.localizedDescription
        }
    }

    // MARK: - Control

    func connect() async {
        lastError = nil
        do {
            let mgr: NETunnelProviderManager
            if let existing = manager {
                mgr = existing
            } else {
                let created = makeManager()
                try await created.saveToPreferences()
                manager = created
                configured = true
                mgr = created
            }

            mgr.isEnabled = true
            // 按需连接：隧道被系统回收或设备重启后自动恢复，后台续签依赖它保持在线。
            let rule = NEOnDemandRuleConnect()
            rule.interfaceTypeMatch = .any
            mgr.onDemandRules = [rule]
            mgr.isOnDemandEnabled = true
            try await mgr.saveToPreferences()
            try mgr.connection.startVPNTunnel()
            syncStatus()
        } catch {
            lastError = error.localizedDescription
        }
    }

    func disconnect() async {
        lastError = nil
        guard let manager else { return }
        do {
            manager.isOnDemandEnabled = false
            try await manager.saveToPreferences()
            manager.connection.stopVPNTunnel()
            syncStatus()
        } catch {
            lastError = error.localizedDescription
        }
    }

    func removeConfiguration() async {
        guard let manager else { return }
        do {
            manager.isOnDemandEnabled = false
            manager.connection.stopVPNTunnel()
            try await manager.removeFromPreferences()
            self.manager = nil
            configured = false
            syncStatus()
        } catch {
            lastError = error.localizedDescription
        }
    }

    // MARK: - Stats

    func fetchStats() async {
        guard status == .connected,
              let session = manager?.connection as? NETunnelProviderSession else {
            stats = nil
            return
        }
        stats = await withCheckedContinuation { continuation in
            do {
                try session.sendProviderMessage(Data("stats".utf8)) { data in
                    let decoded = data.flatMap { try? JSONDecoder().decode(LoopbackStats.self, from: $0) }
                    continuation.resume(returning: decoded)
                }
            } catch {
                continuation.resume(returning: nil)
            }
        }
    }

    // MARK: - Private

    private func makeManager() -> NETunnelProviderManager {
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = LoopbackConstants.tunnelBundleID
        proto.serverAddress = LoopbackConstants.gateway
        proto.providerConfiguration = ["mode": "loopback"]

        let mgr = NETunnelProviderManager()
        mgr.protocolConfiguration = proto
        mgr.localizedDescription = "回环签 · 本地回环"
        mgr.isEnabled = true
        return mgr
    }

    private func syncStatus() {
        guard let connection = manager?.connection else {
            status = .disconnected
            return
        }
        switch connection.status {
        case .invalid: status = .invalid
        case .disconnected: status = .disconnected
        case .connecting: status = .connecting
        case .connected: status = .connected
        case .reasserting: status = .reasserting
        case .disconnecting: status = .disconnecting
        @unknown default: status = .unknown
        }
    }
}
