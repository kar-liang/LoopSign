import Darwin
import XCTest
@testable import LoopSign

/// 免回环直连：接口筛选/排序与回退决策纯逻辑。
final class DirectTransportTests: XCTestCase {
    private func candidate(_ name: String, _ address: String,
                           flags: Int32 = IFF_UP | IFF_RUNNING) -> DirectDeviceTransport.InterfaceCandidate {
        DirectDeviceTransport.InterfaceCandidate(name: name, address: address, flags: flags)
    }

    /// en0 优先、bridge100（个人热点）次之，其余 en/bridge 垫后。
    func testCandidateRanking() {
        let ranked = DirectDeviceTransport.candidates(from: [
            candidate("bridge100", "172.20.10.1"),
            candidate("en1", "192.168.1.9"),
            candidate("en0", "192.168.1.8")
        ])
        XCTAssertEqual(ranked.map(\.name), ["en0", "bridge100", "en1"])
    }

    /// 排除 utun（避免绕回 Loon）、lo0、pdp_ip（蜂窝点对点）、awdl。
    func testExcludesVPNAndCellular() {
        let ranked = DirectDeviceTransport.candidates(from: [
            candidate("utun3", "198.18.0.1"),
            candidate("lo0", "127.0.0.1", flags: IFF_UP | IFF_LOOPBACK),
            candidate("pdp_ip0", "10.0.0.2", flags: IFF_UP | IFF_POINTOPOINT),
            candidate("awdl0", "169.254.1.1")
        ])
        XCTAssertTrue(ranked.isEmpty, "纯蜂窝/仅 VPN 时无候选，应自动回退回环")
    }

    /// 未启用、链路本地地址不入选。
    func testExcludesDownAndLinkLocal() {
        let ranked = DirectDeviceTransport.candidates(from: [
            candidate("en0", "192.168.1.8", flags: IFF_RUNNING),
            candidate("bridge100", "169.254.10.1")
        ])
        XCTAssertTrue(ranked.isEmpty)
    }

    /// 回退决策：直连可达走直连，否则回环。
    func testRouteDecision() {
        XCTAssertEqual(DeviceTransport.route(directReachable: true), .direct)
        XCTAssertEqual(DeviceTransport.route(directReachable: false), .loopback)
    }
}
