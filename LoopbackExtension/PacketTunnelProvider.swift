import Foundation
import NetworkExtension

/// 本地回环隧道扩展。
///
/// 只做一件事：把发往 10.7.0.0/24 的流量收进 utun，由 `LoopbackRelay` 中继到设备本机 127.0.0.1。
/// 不设置 DNS、不接管默认路由，所以除回环网段外的上网流量完全不经过这里。
final class PacketTunnelProvider: NEPacketTunnelProvider {

    private let queue = DispatchQueue(label: "com.loopsign.loopback.provider")
    private var relay: LoopbackRelay?
    private var tunnelStartedAt: Date?

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: LoopbackConstants.gateway)

        let ipv4 = NEIPv4Settings(addresses: [LoopbackConstants.gateway],
                                  subnetMasks: [LoopbackConstants.netmask])
        ipv4.includedRoutes = [NEIPv4Route(destinationAddress: LoopbackConstants.subnet,
                                           subnetMask: LoopbackConstants.netmask)]
        settings.ipv4Settings = ipv4
        settings.mtu = NSNumber(value: LoopbackConstants.mtu)
        // 有意不设置 dnsSettings：系统 DNS 保持不变，普通域名解析不进入隧道。

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else { completionHandler(nil); return }
            if let error {
                completionHandler(error)
                return
            }
            self.queue.async {
                let relay = LoopbackRelay(flow: self.packetFlow, gateway: LoopbackConstants.gateway)
                self.relay = relay
                self.tunnelStartedAt = Date()
                relay.start()
                completionHandler(nil)
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async { [weak self] in
            self?.relay?.stop()
            self?.relay = nil
            self?.tunnelStartedAt = nil
            completionHandler()
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        // 约定：消息 "stats" → 返回 LoopbackStats JSON
        guard let completionHandler else { return }
        queue.async { [weak self] in
            var stats = self?.relay?.snapshot() ?? LoopbackStats()
            if stats.startedAt == nil { stats.startedAt = self?.tunnelStartedAt }
            completionHandler(try? JSONEncoder().encode(stats))
        }
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    override func wake() {
        // 唤醒后无需重建隧道；中继连接会由客户端重连自然恢复。
    }
}
