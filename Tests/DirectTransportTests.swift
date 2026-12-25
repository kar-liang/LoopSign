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

    /// 0.4.2 回退决策：直连建连/握手失败都回退；已回退过或回环阶段失败不再重试。
    func testShouldFallback() {
        XCTAssertTrue(DeviceTransport.shouldFallback(stage: .directConnect, alreadyFellBack: false))
        XCTAssertTrue(DeviceTransport.shouldFallback(stage: .directHandshake, alreadyFellBack: false),
                      "49152 直连握手被重置必须触发回退")
        XCTAssertFalse(DeviceTransport.shouldFallback(stage: .directHandshake, alreadyFellBack: true),
                       "只回退一次，防无限重试")
        XCTAssertFalse(DeviceTransport.shouldFallback(stage: .loopback, alreadyFellBack: false))
        XCTAssertFalse(DeviceTransport.shouldFallback(stage: .loopback, alreadyFellBack: true))
    }

    /// 路线记忆：回退后记住回环，后续出站直接走回环。
    func testRouteMemory() {
        DeviceTransport.resetRouteMemoryForTests()
        XCTAssertNil(DeviceTransport.preferredRoute)
        DeviceTransport.remember(.loopback)
        XCTAssertEqual(DeviceTransport.preferredRoute, .loopback)
        DeviceTransport.resetRouteMemoryForTests()
        XCTAssertNil(DeviceTransport.preferredRoute)
    }

    /// 编排：直连握手失败 → 拉起回环准备一次 → 回环握手成功。
    func testHandshakeFailureFallsBackOnce() async throws {
        DeviceTransport.resetRouteMemoryForTests()
        defer { DeviceTransport.resetRouteMemoryForTests() }
        var prepareCount = 0
        var loopbackCount = 0
        let directStream = FakeStream()
        let value = try await DeviceTransport.attemptWithFallback(
            direct: { directStream },
            prepareLoopback: { prepareCount += 1 },
            loopback: { loopbackCount += 1; return FakeStream() },
            handshake: { stream in
                if stream === directStream { throw ByteStreamError.io("recv 失败 errno=54") }
                return "loopback-ok"
            })
        XCTAssertEqual(value, "loopback-ok")
        XCTAssertEqual(prepareCount, 1, "回退前应拉起回环一次")
        XCTAssertEqual(loopbackCount, 1)
        XCTAssertTrue(directStream.closed, "握手失败的直连流应被关闭")
        XCTAssertEqual(DeviceTransport.preferredRoute, .loopback)
    }

    /// 编排：直连建连失败同样回退；回环握手再失败原样抛错、不再重试。
    func testLoopbackFailureDoesNotRetry() async {
        DeviceTransport.resetRouteMemoryForTests()
        defer { DeviceTransport.resetRouteMemoryForTests() }
        var prepareCount = 0
        var loopbackCount = 0
        do {
            _ = try await DeviceTransport.attemptWithFallback(
                direct: { throw ByteStreamError.timeout },
                prepareLoopback: { prepareCount += 1 },
                loopback: { loopbackCount += 1; return FakeStream() },
                handshake: { _ -> String in throw ByteStreamError.closed })
            XCTFail("回环握手失败应抛错")
        } catch {
            XCTAssertEqual(prepareCount, 1)
            XCTAssertEqual(loopbackCount, 1, "只回退重试一次")
        }
    }

    /// 编排：直连握手成功不回退、不拉起回环。
    func testDirectSuccessNoFallback() async throws {
        DeviceTransport.resetRouteMemoryForTests()
        defer { DeviceTransport.resetRouteMemoryForTests() }
        var prepareCount = 0
        let value = try await DeviceTransport.attemptWithFallback(
            direct: { FakeStream() },
            prepareLoopback: { prepareCount += 1 },
            loopback: { XCTFail("直连成功不应走回环"); return FakeStream() },
            handshake: { _ in "direct-ok" })
        XCTAssertEqual(value, "direct-ok")
        XCTAssertEqual(prepareCount, 0)
        XCTAssertEqual(DeviceTransport.preferredRoute, .direct)
    }
}

/// 最小假字节流（编排测试用）。
private final class FakeStream: ByteStream {
    private(set) var closed = false
    func readExact(_ count: Int) async throws -> Data { Data(count: count) }
    func readSome(max: Int) async throws -> Data { Data() }
    func write(_ data: Data) async throws {}
    func close() { closed = true }
}
