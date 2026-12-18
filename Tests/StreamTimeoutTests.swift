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
}
