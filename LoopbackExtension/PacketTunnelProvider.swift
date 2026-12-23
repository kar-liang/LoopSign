import Foundation
import NetworkExtension

/// 内置回环隧道扩展：只做包反射，不代理、不改端口、不接管默认路由。
///
/// 网络设置与 LocalDevVPN 约定一致：接口 10.7.1.1/32、对端 10.7.0.1/32，
/// includedRoutes 只有 10.7.0.1/32 一条，其余流量完全不进隧道；
/// 不设 DNS、不设 IPv6。App 连接 10.7.0.1:49152（RSD）/ 62078（lockdown）
/// 的包进 utun 后交换源/目的地址写回，落回本机系统服务。
/// 反射思路参考 soci-art/3uFPSync-iOS（MIT，Copyright (c) 2026 Grace (soci-art)）。
final class PacketTunnelProvider: NEPacketTunnelProvider {

    private var startedAt: Date?
    private var reflectedPackets: UInt64 = 0
    private var reflectedBytes: UInt64 = 0

    override func startTunnel(options: [String: NSObject]?,
                              completionHandler: @escaping (Error?) -> Void) {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: LoopbackConstants.gateway)

        let ipv4 = NEIPv4Settings(addresses: [LoopbackConstants.interfaceAddress],
                                  subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route(destinationAddress: LoopbackConstants.gateway,
                                           subnetMask: "255.255.255.255")]
        ipv4.excludedRoutes = [.default()]
        settings.ipv4Settings = ipv4
        settings.mtu = NSNumber(value: LoopbackConstants.mtu)

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else { completionHandler(error); return }
            if let error {
                completionHandler(error)
                return
            }
            self.startedAt = Date()
            self.reflectPackets()
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason,
                             completionHandler: @escaping () -> Void) {
        startedAt = nil
        completionHandler()
    }

    /// 读包 → 交换源/目的地址 → 写回 → 续读。无状态，不建连接表。
    private func reflectPackets() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self else { return }
            let reflected = packets.enumerated().map { index, packet in
                PacketReflection.reflected(packet, protocolFamily: protocols[index])
            }
            self.reflectedPackets += UInt64(reflected.count)
            self.reflectedBytes += UInt64(reflected.reduce(0) { $0 + $1.count })
            self.packetFlow.writePackets(reflected, withProtocols: protocols)
            self.reflectPackets()
        }
    }

    override func handleAppMessage(_ messageData: Data,
                                   completionHandler: ((Data?) -> Void)?) {
        // 约定：消息 "stats" → 返回 LoopbackStats JSON（反射计数放在 bytesToDevice）。
        guard let completionHandler else { return }
        let stats = LoopbackStats(activeConnections: 0,
                                  totalConnections: Int(clamping: reflectedPackets),
                                  bytesToDevice: reflectedBytes,
                                  bytesFromDevice: 0,
                                  droppedPackets: 0,
                                  startedAt: startedAt)
        completionHandler(try? JSONEncoder().encode(stats))
    }
}
