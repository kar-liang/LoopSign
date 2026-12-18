import Foundation

/// CDTunnel 握手（M2c 桥接 M2d）：TLS 流内先交换一帧
/// 「CDTunnel」+ u16 BE 长度 + JSON（clientHandshakeRequest / mtu），
/// 服务端回 clientParameters（地址/掩码/mtu）、serverAddress、serverRSDPort；
/// 之后流内是原始 IPv6 包（M2d 用户态 TCP 消费）。
enum CDTunnel {
    struct TunnelInfo: Equatable {
        let clientAddress: String
        let clientNetmask: String
        let mtu: Int
        let serverAddress: String
        let serverRSDPort: Int
    }

    enum TunnelError: LocalizedError {
        case badMagic
        case badResponse(String)
        case timeout

        var errorDescription: String? {
            switch self {
            case .badMagic: return "CDTunnel 响应魔数不符"
            case .badResponse(let detail): return "CDTunnel 响应异常：\(detail)"
            case .timeout: return "CDTunnel 握手超时（15s 内未收到响应）"
            }
        }
    }

    static let magic = Data("CDTunnel".utf8)
    static let defaultMTU = 16000

    static func handshakeRequest(mtu: Int = defaultMTU) -> Data {
        let json = "{\"type\":\"clientHandshakeRequest\",\"mtu\":\(mtu)}"
        var frame = magic
        var lenBE = UInt16(json.utf8.count).bigEndian
        withUnsafeBytes(of: &lenBE) { frame.append(contentsOf: $0) }
        frame.append(Data(json.utf8))
        return frame
    }

    static func parseResponse(frame: Data) throws -> TunnelInfo {
        guard frame.count >= 10, frame.prefix(8) == magic else { throw TunnelError.badMagic }
        let len = (Int(frame[8]) << 8) | Int(frame[9])
        guard frame.count >= 10 + len else { throw TunnelError.badResponse("长度不足") }
        let body = frame.subdata(in: 10..<(10 + len))
        // serverRSDPort / mtu 缺省时按 idevice 的默认值兜底（0 / 1500），
        // 不因可选字段缺失把整条链路判失败。
        guard let obj = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              let params = obj["clientParameters"] as? [String: Any],
              let address = params["address"] as? String,
              let serverAddress = obj["serverAddress"] as? String else {
            throw TunnelError.badResponse("缺 clientParameters/serverAddress")
        }
        return TunnelInfo(
            clientAddress: address,
            clientNetmask: params["netmask"] as? String ?? "",
            mtu: (params["mtu"] as? NSNumber)?.intValue ?? 1500,
            serverAddress: serverAddress,
            serverRSDPort: (obj["serverRSDPort"] as? NSNumber)?.intValue ?? 0)
    }

    /// 在已建立的 TLS 流上完成 CDTunnel 握手，返回隧道参数。
    /// 带 15s 总超时：超时关流打断等待中的读，抛明确错误而非挂死。
    static func handshake(over stream: ByteStream, mtu: Int = defaultMTU, timeout: TimeInterval = 15) async throws -> TunnelInfo {
        let flag = TimeoutFlag()
        return try await withThrowingTaskGroup(of: TunnelInfo.self) { group in
            group.addTask {
                try await stream.write(handshakeRequest(mtu: mtu))
                let header = try await stream.readExact(10)
                guard header.prefix(8) == magic else { throw TunnelError.badMagic }
                let len = (Int(header[8]) << 8) | Int(header[9])
                let body = try await stream.readExact(len)
                return try parseResponse(frame: header + body)
            }
            group.addTask {
                try await Task.sleep(nanoseconds: UInt64(timeout * 1_000_000_000))
                flag.mark()
                stream.close()
                throw TunnelError.timeout
            }
            defer { group.cancelAll() }
            do {
                return try await group.next()!
            } catch {
                if flag.isMarked { throw TunnelError.timeout }
                throw error
            }
        }
    }
}
