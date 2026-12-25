import Foundation

/// IPv4 包反射：交换源/目的地址后原样写回 utun。
///
/// 思路参考 soci-art/3uFPSync-iOS 的内置回环（MIT License，
/// Copyright (c) 2026 Grace (soci-art)）与 LocalDevVPN / StosVPN 的约定：
/// 本机发往 10.7.0.1:<port> 的包反射后目的变成本机接口地址、端口不变，
/// 内核投递给监听该端口的系统服务（RSD 49152 / lockdown 62078）；
/// 回包再次反射，连接在本机内部闭合。
///
/// 校验和无需重算：IPv4 头校验和与 TCP/UDP 伪头校验和都是 16 位字的
/// 反码和，交换源/目的地址只是换了求和项的位置，和不变。
enum PacketReflection {
    /// AF_INET。Shared 层不引 NetworkExtension，用字面值与 packetFlow 的协议族比对。
    static let ipv4Family: NSNumber = 2

    /// 返回反射后的包；非 IPv4 或过短的包原样返回（路由层已只放行 10.7.0.1/32）。
    static func reflected(_ packet: Data, protocolFamily: NSNumber) -> Data {
        guard protocolFamily == ipv4Family, packet.count >= 20 else { return packet }
        var bytes = [UInt8](packet)
        // IPv4 头：字节 12-15 源地址，16-19 目的地址。
        for offset in 0..<4 {
            bytes.swapAt(12 + offset, 16 + offset)
        }
        return Data(bytes)
    }
}
