import Darwin
import XCTest
@testable import LoopSign

final class WireGuardResponderServiceTests: XCTestCase {

    func testLoopbackValidationAndRetryDelay() {
        XCTAssertTrue(WireGuardResponderService.isLoopbackAddress(
            networkOrderAddress: UInt32(0x7F00_0001).bigEndian))
        XCTAssertTrue(WireGuardResponderService.isLoopbackAddress(
            networkOrderAddress: UInt32(0x7F00_0002).bigEndian))
        XCTAssertFalse(WireGuardResponderService.isLoopbackAddress(
            networkOrderAddress: UInt32(0x0A07_0001).bigEndian))
        XCTAssertFalse(WireGuardResponderService.isLoopbackAddress(
            networkOrderAddress: UInt32(0x0000_0000).bigEndian))
        XCTAssertEqual(WireGuardResponderService.takeoverRetryDelay, 0.7, accuracy: 0.001)
    }

    func testLoopbackTunnelAddressMatching() {
        XCTAssertTrue(LoopbackDiagnostics.isLoopbackTunnelAddress(hostOrderAddress: 0x0A07_000A))
        XCTAssertTrue(LoopbackDiagnostics.isLoopbackTunnelAddress(hostOrderAddress: 0x0A07_0001))
        XCTAssertFalse(LoopbackDiagnostics.isLoopbackTunnelAddress(hostOrderAddress: 0x0A08_000A))
        XCTAssertFalse(LoopbackDiagnostics.isLoopbackTunnelAddress(hostOrderAddress: 0x7F00_0001))
    }

    func testWriteConfigFile() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("loopsign-wg-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let url = try WireGuardLoopbackConfig.writeConfigFile(directory: directory)
        XCTAssertEqual(url.lastPathComponent, "Loopback.conf")
        let text = try String(contentsOf: url, encoding: .utf8)
        XCTAssertTrue(text.hasPrefix("[Interface]\n"))
        XCTAssertTrue(text.contains("Endpoint = 127.0.0.1:51820"))
        XCTAssertTrue(text.hasSuffix("\n"))
    }

    /// 真实 UDP 往返：服务层监听 → 扮演 WireGuard App 发 initiation → 收到 response。
    @MainActor
    func testUDPHandshakeRoundtrip() async throws {
        let port = try freeUDPPort()
        let service = WireGuardResponderService(port: port)
        service.ensureRunning()
        defer { service.stop() }
        let state = await service.waitUntilSettled(timeout: 3)
        XCTAssertEqual(state, .listening)

        let app = WireGuardResponder(
            privateKey: Data(base64Encoded: WireGuardLoopbackConfig.clientPrivateKeyBase64)!,
            peerPublicKey: Data(base64Encoded: WireGuardLoopbackConfig.responderPublicKeyBase64)!
        )
        let initiation = try XCTUnwrap(app.initiate())
        let response = try sendAndReceive(initiation, port: port)
        XCTAssertEqual(response.count, 92)
        XCTAssertEqual(response.first, 2)

        // 统计经 socket 队列回调回主线程，轮询等它落定（CI 负载高时固定 sleep 不够）。
        let deadline = Date().addingTimeInterval(3)
        while Date() < deadline, service.snapshot.handshakeCount != 1 {
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertEqual(service.snapshot.handshakeCount, 1)
    }

    /// 端口被占时进入 portHeldByOther，对方释放后 700ms 重试节奏内接管。
    @MainActor
    func testPortTakeoverAfterOccupierReleases() async throws {
        let port = try freeUDPPort()
        let occupier = try bindUDPSocket(port: port)
        let service = WireGuardResponderService(port: port)
        service.ensureRunning()
        defer { service.stop() }

        var state = await service.waitUntilSettled(timeout: 3)
        XCTAssertEqual(state, .portHeldByOther)

        close(occupier)
        let deadline = Date().addingTimeInterval(3)
        while Date() < deadline, service.state != .listening {
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        state = service.state
        XCTAssertEqual(state, .listening)
    }

    @MainActor
    func testStopReleasesPort() async throws {
        let port = try freeUDPPort()
        let service = WireGuardResponderService(port: port)
        service.ensureRunning()
        let state = await service.waitUntilSettled(timeout: 3)
        XCTAssertEqual(state, .listening)

        service.stop()
        // stop 经串行队列执行，轮询等端口可重新 bind。
        let deadline = Date().addingTimeInterval(3)
        var rebound: Int32 = -1
        while Date() < deadline {
            if let fd = try? bindUDPSocket(port: port) {
                rebound = fd
                break
            }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        XCTAssertGreaterThanOrEqual(rebound, 0)
        if rebound >= 0 { close(rebound) }
    }

    // MARK: - BSD helpers

    private func freeUDPPort() throws -> UInt16 {
        let fd = try bindUDPSocket(port: 0)
        defer { close(fd) }
        var address = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let result = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &length)
            }
        }
        guard result == 0 else { throw NSError(domain: "test", code: Int(errno)) }
        return UInt16(bigEndian: address.sin_port)
    }

    private func bindUDPSocket(port: UInt16) throws -> Int32 {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { throw NSError(domain: "test", code: Int(errno)) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr = in_addr(s_addr: UInt32(0x7F00_0001).bigEndian)
        let result = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard result == 0 else {
            let code = errno
            close(fd)
            throw NSError(domain: "test", code: Int(code))
        }
        return fd
    }

    private func sendAndReceive(_ datagram: Data, port: UInt16) throws -> Data {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { throw NSError(domain: "test", code: Int(errno)) }
        defer { close(fd) }

        var timeout = timeval(tv_sec: 3, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr = in_addr(s_addr: UInt32(0x7F00_0001).bigEndian)

        let sent = datagram.withUnsafeBytes { raw in
            withUnsafePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(fd, raw.baseAddress, datagram.count, 0, $0,
                           socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        guard sent == datagram.count else { throw NSError(domain: "test", code: Int(errno)) }

        var buffer = [UInt8](repeating: 0, count: 2048)
        let received = recv(fd, &buffer, buffer.count, 0)
        guard received > 0 else { throw NSError(domain: "test", code: Int(errno)) }
        return Data(buffer[0..<received])
    }
}
