import XCTest
@testable import LoopSign

/// 内置回环包反射：交换 IPv4 源/目的地址，端口与载荷不动，校验和天然不变。
final class LoopbackReflectionTests: XCTestCase {

    /// 构造一个最小 IPv4/TCP 包：10.7.1.1:50000 -> 10.7.0.1:49152。
    private func makePacket() -> Data {
        var bytes = [UInt8](repeating: 0, count: 40)
        bytes[0] = 0x45 // IPv4, IHL 5
        bytes[2] = 0x00; bytes[3] = 40 // 总长
        bytes[8] = 64 // TTL
        bytes[9] = 6 // TCP
        bytes[12] = 10; bytes[13] = 7; bytes[14] = 1; bytes[15] = 1 // 源 10.7.1.1
        bytes[16] = 10; bytes[17] = 7; bytes[18] = 0; bytes[19] = 1 // 目的 10.7.0.1
        bytes[20] = 0xC3; bytes[21] = 0x50 // 源端口 50000
        bytes[22] = 0xC0; bytes[23] = 0x00 // 目的端口 49152
        return Data(bytes)
    }

    func testReflectSwapsSourceAndDestinationOnly() {
        let packet = makePacket()
        let reflected = PacketReflection.reflected(packet, protocolFamily: PacketReflection.ipv4Family)
        let bytes = [UInt8](reflected)
        XCTAssertEqual(Array(bytes[12..<16]), [10, 7, 0, 1], "源应变为对端 10.7.0.1")
        XCTAssertEqual(Array(bytes[16..<20]), [10, 7, 1, 1], "目的应变为本机接口 10.7.1.1")
        XCTAssertEqual(Array(bytes[20..<24]), [0xC3, 0x50, 0xC0, 0x00], "端口不动")
        XCTAssertEqual(reflected.count, packet.count)
        // 二次反射回到原包（回包路径）。
        XCTAssertEqual(PacketReflection.reflected(reflected, protocolFamily: PacketReflection.ipv4Family),
                       packet)
    }

    func testReflectLeavesNonIPv4AndShortPacketsAlone() {
        let packet = makePacket()
        XCTAssertEqual(PacketReflection.reflected(packet, protocolFamily: 30), packet, "IPv6 原样")
        let short = Data([0x45, 0x00, 0x00])
        XCTAssertEqual(PacketReflection.reflected(short, protocolFamily: PacketReflection.ipv4Family),
                       short, "过短包原样")
    }

    func testLoopbackAddressPlan() {
        XCTAssertEqual(LoopbackConstants.gateway, "10.7.0.1")
        XCTAssertEqual(LoopbackConstants.interfaceAddress, "10.7.1.1")
        XCTAssertNotEqual(LoopbackConstants.gateway, LoopbackConstants.interfaceAddress,
                          "接口地址不能与对端相同，否则包不进隧道")
    }
}
