import Foundation
import Network
import Security

/// iOS 17+ 远程配对（RemotePairing / RSD）客户端骨架。
///
/// 连接路径：`10.7.0.1:49152`（穿过本地回环隧道，由扩展中继到设备本机 remoted）→ TLS-PSK 握手
/// → RSDCheckin 拿到服务表 → 取 `com.apple.mobile.installation_proxy` 句柄。
///
/// 说明：RemotePairing 的配对文件字段与 TLS-PSK 绑定方式、RSD 消息帧格式属于 Apple 私有协议，
/// 本文件把帧格式与字段映射集中在 `Framing` / `RemotePairingMaterial` 两处，便于按真机抓包校准。
final class RSDClient {

    /// 从配对文件 plist 提取的远程配对素材。
    struct RemotePairingMaterial {
        let udid: String
        let hostID: String
        let psk: Data
        let pskIdentity: Data
        let serverPort: UInt16

        /// 解析配对文件。远程配对文件至少需要 udid 与公私钥字段之一。
        init?(plist: [String: Any]) {
            let udid = (plist["udid"] as? String) ?? (plist["DeviceUDID"] as? String) ?? ""
            let hostID = (plist["host_id"] as? String) ?? (plist["HostID"] as? String) ?? ""
            guard !udid.isEmpty else { return nil }
            guard let hostKey = (plist["host_public_key"] as? Data) ?? (plist["device_public_key"] as? Data),
                  !hostKey.isEmpty else { return nil }
            self.udid = udid
            self.hostID = hostID
            self.psk = hostKey
            self.pskIdentity = Data((plist["device_public_key"] as? Data) ?? Data(hostID.utf8))
            self.serverPort = LoopbackConstants.rsdPort
        }
    }

    enum Framing {
        /// RSD 帧：4 字节小端长度 + plist（二进制）字典。
        static func encode(_ message: [String: Any]) throws -> Data {
            let body = try PropertyListSerialization.data(fromPropertyList: message, format: .binary, options: 0)
            var length = UInt32(body.count).littleEndian
            var frame = Data(bytes: &length, count: 4)
            frame.append(body)
            return frame
        }

        static func decode(_ body: Data) throws -> [String: Any] {
            guard let plist = try PropertyListSerialization.propertyList(from: body, format: nil) as? [String: Any] else {
                throw InstallError.protocolError("RSD 帧不是 plist 字典")
            }
            return plist
        }
    }

    struct CheckinResult {
        let services: [String: [String: Any]]
        let raw: [String: Any]
    }

    private let host: String
    private let material: RemotePairingMaterial
    private let queue = DispatchQueue(label: "com.loopsign.rsd")
    private var connection: NWConnection?

    init(host: String = LoopbackConstants.gateway, material: RemotePairingMaterial) {
        self.host = host
        self.material = material
    }

    // MARK: - Connect

    /// 建立 TCP + TLS-PSK 连接并完成 RSDCheckin。
    func checkin(timeout: TimeInterval = 8) async throws -> CheckinResult {
        try await connect(timeout: timeout)
        let uuid = UUID().uuidString
        let request: [String: Any] = [
            "Request": "RSDCheckin",
            "ProtocolVersion": "1.0",
            "UUID": uuid,
            "ClientInfo": ["Entitlements": []]
        ]
        try await send(request)
        let response = try await receive()
        let services = response["Services"] as? [String: [String: Any]] ?? [:]
        guard !services.isEmpty else {
            throw InstallError.protocolError("RSDCheckin 响应缺少 Services")
        }
        return CheckinResult(services: services, raw: response)
    }

    func close() {
        connection?.cancel()
        connection = nil
    }

    // MARK: - Transport

    private func makeParameters() -> NWParameters {
        let tls = NWProtocolTLS.Options()
        // TLS-PSK：使用配对文件派生的预共享密钥（字段映射见 RemotePairingMaterial）
        let secOptions = tls.securityProtocolOptions
        if let psk = Self.dispatchData(copying: material.psk),
           let identity = Self.dispatchData(copying: material.pskIdentity) {
            sec_protocol_options_add_pre_shared_key(secOptions, psk, identity)
        }
        return NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
    }

    /// 把 Data 复制成 dispatch_data_t（destructor 传 nil 时系统会拷贝缓冲区）。
    private static func dispatchData(copying data: Data) -> dispatch_data_t? {
        data.withUnsafeBytes { buffer -> dispatch_data_t? in
            guard let base = buffer.baseAddress, buffer.count > 0 else { return nil }
            return dispatch_data_create(base, buffer.count, nil, nil)
        }
    }

    private func connect(timeout: TimeInterval) async throws {
        guard let port = NWEndpoint.Port(rawValue: material.serverPort) else {
            throw InstallError.transport("无效端口")
        }
        let connection = NWConnection(host: NWEndpoint.Host(host), port: port, using: makeParameters())
        self.connection = connection

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let gate = OnceGate()
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if gate.finish() { continuation.resume() }
                case .failed(let error):
                    if gate.finish() { continuation.resume(throwing: InstallError.transport(error.localizedDescription)) }
                case .waiting(let error):
                    if gate.finish() { continuation.resume(throwing: InstallError.transport(error.localizedDescription)) }
                default:
                    break
                }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) {
                if gate.finish() { continuation.resume(throwing: InstallError.transport("连接超时")) }
            }
        }
    }

    private func send(_ message: [String: Any]) async throws {
        guard let connection else { throw InstallError.transport("未连接") }
        let frame = try Framing.encode(message)
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            connection.send(content: frame, completion: .contentProcessed { error in
                if let error { continuation.resume(throwing: InstallError.transport(error.localizedDescription)) }
                else { continuation.resume() }
            })
        }
    }

    private func receive() async throws -> [String: Any] {
        guard let connection else { throw InstallError.transport("未连接") }
        let header = try await receiveExact(connection, count: 4)
        let length = header.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 0, as: UInt32.self) }.littleEndian
        guard length > 0, length < 8 * 1024 * 1024 else {
            throw InstallError.protocolError("RSD 帧长度异常：\(length)")
        }
        let body = try await receiveExact(connection, count: Int(length))
        return try Framing.decode(body)
    }

    private func receiveExact(_ connection: NWConnection, count: Int) async throws -> Data {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
            connection.receive(minimumIncompleteLength: count, maximumLength: count) { data, _, isComplete, error in
                if let error {
                    continuation.resume(throwing: InstallError.transport(error.localizedDescription))
                } else if let data, data.count == count {
                    continuation.resume(returning: data)
                } else if isComplete {
                    continuation.resume(throwing: InstallError.transport("连接已关闭"))
                } else {
                    continuation.resume(throwing: InstallError.transport("读取到不完整的数据"))
                }
            }
        }
    }
}

/// 保证一次性回调只触发一次。
private final class OnceGate: @unchecked Sendable {
    private let lock = NSLock()
    private var finished = false

    func finish() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if finished { return false }
        finished = true
        return true
    }
}
