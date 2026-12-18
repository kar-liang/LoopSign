import Foundation
import Network

/// 字节流抽象：所有安装协议层只依赖它，不直接碰 NWConnection。
/// readExact 保证读满 count 字节或抛错；readSome 返回 1...max 字节（EOF 抛 closed）。
protocol ByteStream: AnyObject {
    func readExact(_ count: Int) async throws -> Data
    func readSome(max: Int) async throws -> Data
    func write(_ data: Data) async throws
    func close()
}

enum ByteStreamError: LocalizedError {
    case closed
    case timeout
    case io(String)

    var errorDescription: String? {
        switch self {
        case .closed: return "连接已关闭"
        case .timeout: return "连接超时"
        case .io(let message): return message
        }
    }
}

/// NWConnection 裸 TCP 实现：带内部缓冲，.waiting 不判失败（隧道刚起时是常态），
/// 读写全部带超时，Task 取消向下传导为关连接。
final class NWByteStream: ByteStream, @unchecked Sendable {
    private let connection: NWConnection
    private let queue = DispatchQueue(label: "loopsign.bytestream")
    private let lock = NSLock()
    private var buffer = Data()
    private var waiters: [(count: Int, continuation: CheckedContinuation<Data, Error>)] = []
    private var isClosed = false
    private var failure: Error?

    private init(connection: NWConnection) {
        self.connection = connection
    }

    /// 包装监听器接受的入站连接（设备发起配对用）。
    static func wrap(connection: NWConnection, timeout: TimeInterval = 10) async throws -> NWByteStream {
        let stream = NWByteStream(connection: connection)
        try await stream.start(timeout: timeout)
        return stream
    }

    static func connect(host: String, port: UInt16, timeout: TimeInterval = 10) async throws -> NWByteStream {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            throw ByteStreamError.io("无效端口 \(port)")
        }
        let connection = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
        let stream = NWByteStream(connection: connection)
        try await stream.start(timeout: timeout)
        return stream
    }

    private func start(timeout: TimeInterval) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let gate = ResumeGate()
            connection.stateUpdateHandler = { [weak self] state in
                switch state {
                case .ready:
                    AppLog.info("install", "TCP 连接就绪")
                    self?.beginReceiving()
                    gate.resume(continuation, with: .success(()))
                case .waiting(let error):
                    AppLog.warn("install", "TCP 等待中：\(error.localizedDescription)")
                case .failed(let error):
                    AppLog.warn("install", "TCP 连接失败：\(error.localizedDescription)")
                    self?.fail(ByteStreamError.io(error.localizedDescription))
                    gate.resume(continuation, with: .failure(ByteStreamError.io(error.localizedDescription)))
                case .cancelled:
                    AppLog.warn("install", "TCP 连接被取消")
                    gate.resume(continuation, with: .failure(ByteStreamError.closed))
                default:
                    break
                }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) { [weak self] in
                // 只在连接尚未就绪时才按超时处理；已就绪的连接不能被启动超时误关。
                if gate.resume(continuation, with: .failure(ByteStreamError.timeout)) {
                    self?.close()
                }
            }
        }
    }

    private func beginReceiving() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.append(data)
            }
            if let error {
                self.fail(ByteStreamError.io(error.localizedDescription))
                return
            }
            if isComplete {
                self.fail(ByteStreamError.closed)
                return
            }
            self.beginReceiving()
        }
    }

    private func append(_ data: Data) {
        lock.lock()
        buffer.append(data)
        var ready: [(CheckedContinuation<Data, Error>, Data)] = []
        waiters.removeAll { waiter in
            if waiter.count == 0 {
                // readSome：有数据就给（至多 max 已在 count 里编码为负数约定，见 readSome）
                return false
            }
            if buffer.count >= waiter.count {
                let chunk = buffer.prefix(waiter.count)
                buffer.removeFirst(waiter.count)
                ready.append((waiter.continuation, Data(chunk)))
                return true
            }
            return false
        }
        lock.unlock()
        for (continuation, chunk) in ready { continuation.resume(returning: chunk) }
    }

    private func fail(_ error: Error) {
        lock.lock()
        let firstFailure = failure == nil
        if failure == nil { failure = error }
        let pending = waiters
        waiters.removeAll()
        lock.unlock()
        if firstFailure { AppLog.warn("install", "TCP 流终止：\(error.localizedDescription)") }
        for waiter in pending { waiter.continuation.resume(throwing: error) }
    }

    func readExact(_ count: Int) async throws -> Data {
        if count == 0 { return Data() }
        return try await withCheckedThrowingContinuation { continuation in
            lock.lock()
            if buffer.count >= count {
                let chunk = Data(buffer.prefix(count))
                buffer.removeFirst(count)
                lock.unlock()
                continuation.resume(returning: chunk)
                return
            }
            if let failure {
                lock.unlock()
                continuation.resume(throwing: failure)
                return
            }
            if isClosed {
                lock.unlock()
                continuation.resume(throwing: ByteStreamError.closed)
                return
            }
            waiters.append((count: count, continuation: continuation))
            lock.unlock()
        }
    }

    func readSome(max: Int) async throws -> Data {
        lock.lock()
        if !buffer.isEmpty {
            let chunk = Data(buffer.prefix(max))
            buffer.removeFirst(chunk.count)
            lock.unlock()
            return chunk
        }
        lock.unlock()
        // 缓冲为空时等 1 字节再取（readExact(1) 会等到数据或失败）
        let first = try await readExact(1)
        lock.lock()
        let rest = Data(buffer.prefix(max - 1))
        buffer.removeFirst(rest.count)
        lock.unlock()
        return first + rest
    }

    func write(_ data: Data) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            connection.send(content: data, completion: .contentProcessed { error in
                if let error {
                    continuation.resume(throwing: ByteStreamError.io(error.localizedDescription))
                } else {
                    continuation.resume()
                }
            })
        }
    }

    func close() {
        lock.lock()
        isClosed = true
        lock.unlock()
        connection.cancel()
        fail(ByteStreamError.closed)
    }
}

/// 给一段流操作加总超时：超时先关流打断挂起的读，再抛明确的超时错误。
/// 真竞速实现（continuation + 先到者胜）：不用任务组，因为任务组在作用域
/// 退出时会等所有子任务结束——读若不响应取消（如测试管道流），超时也
/// 退不出来（2026-12-18 CI：InstallFlowTests 挂死 24 分钟）。超时后
/// 操作任务被遗弃（流已关，它最终会以错误结束，结果被丢弃）。
func withStreamTimeout<T>(
    _ seconds: TimeInterval,
    stream: ByteStream,
    label: String,
    operation: @escaping @Sendable () async throws -> T
) async throws -> T {
    let box = try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<TimeoutResultBox<T>, Error>) in
        let gate = ResumeGate()
        Task {
            do {
                let box = TimeoutResultBox<T>()
                box.value = try await operation()
                if gate.claim() { continuation.resume(returning: box) }
            } catch {
                if gate.claim() { continuation.resume(throwing: error) }
            }
        }
        Task {
            try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            if gate.claim() {
                stream.close()
                continuation.resume(throwing: ByteStreamError.io("\(label)超时（\(Int(seconds))s 内未完成）"))
            }
        }
    }
    return box.value!
}

/// continuation 只恢复一次的门闩。
final class ResumeGate: @unchecked Sendable {
    private let lock = NSLock()
    private var claimed = false

    func claim() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if claimed { return false }
        claimed = true
        return true
    }
}

/// 超时竞速的结果盒子（泛型函数内不能嵌套定义类型，故置于文件作用域）。
final class TimeoutResultBox<T>: @unchecked Sendable { var value: T? }

/// 保证 continuation 只 resume 一次。
final class ResumeGate: @unchecked Sendable {
    private let lock = NSLock()
    private var resumed = false

    @discardableResult
    func resume<T>(_ continuation: CheckedContinuation<T, Error>, with result: Result<T, Error>) -> Bool {
        lock.lock()
        let shouldResume = !resumed
        resumed = true
        lock.unlock()
        if shouldResume { continuation.resume(with: result) }
        return shouldResume
    }
}
