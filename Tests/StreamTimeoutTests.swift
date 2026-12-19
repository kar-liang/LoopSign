import XCTest
@testable import LoopSign

/// withStreamTimeout 真竞速回归：2026-12-18 CI 中 InstallFlowTests
/// 挂死 24 分钟——旧任务组实现等不响应取消的读，超时也退不出来。
final class StreamTimeoutTests: XCTestCase {
    private final class NeverStream: ByteStream, @unchecked Sendable {
        func readExact(_ count: Int) async throws -> Data {
            // 永不返回、且不响应取消的读（模拟管道流挂起）。
            await withCheckedContinuation { (_: CheckedContinuation<Void, Never>) in }
            return Data()
        }
        func readSome(max: Int) async throws -> Data { try await readExact(max) }
        func write(_ data: Data) async throws {}
        func close() {}
    }

    func testTimeoutEscapesHungRead() async {
        let stream = NeverStream()
        let start = Date()
        do {
            _ = try await withStreamTimeout(0.3, stream: stream, label: "测试") {
                try await stream.readExact(4)
            }
            XCTFail("应超时抛错")
        } catch {
            XCTAssertLessThan(Date().timeIntervalSince(start), 3, "超时应在 0.3s 左右返回，不等挂起的读")
        }
    }

    func testFastOperationReturns() async throws {
        let stream = NeverStream()
        let value = try await withStreamTimeout(5, stream: stream, label: "测试") { 42 }
        XCTAssertEqual(value, 42)
    }

    /// 操作先完成时，超时任务不得在之后关流误杀同一流上的后续操作
    /// （2026-12-18 CI：AFC 响应超时误报）。
    func testCompletedOperationDoesNotCloseStreamLater() async throws {
        let stream = CloseCountingStream()
        _ = try await withStreamTimeout(0.3, stream: stream, label: "测试") { 1 }
        try await Task.sleep(nanoseconds: 600_000_000)
        XCTAssertEqual(stream.closeCount, 0, "操作已完成，超时任务不应关流")
    }

    private final class CloseCountingStream: ByteStream, @unchecked Sendable {
        private let lock = NSLock()
        private(set) var closeCount = 0
        func readExact(_ count: Int) async throws -> Data { Data(count: count) }
        func readSome(max: Int) async throws -> Data { Data(count: max) }
        func write(_ data: Data) async throws {}
        func close() {
            lock.lock()
            closeCount += 1
            lock.unlock()
        }
    }
}
