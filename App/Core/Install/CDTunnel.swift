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

        var errorDescription: String? {
            switch self {
            case .badMagic: return "CDTunnel 响应魔数不符"
            case .badResponse(let detail): return "CDTunnel 响应异常：\(detail)"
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
        guard let obj = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              let params = obj["clientParameters"] as? [String: Any],
              let address = params["address"] as? String,
              let serverAddress = obj["serverAddress"] as? String,
              let rsdPort = (obj["serverRSDPort"] as? NSNumber)?.intValue else {
            throw TunnelError.badResponse("缺 clientParameters/serverAddress/serverRSDPort")
        }
        return TunnelInfo(
            clientAddress: address,
            clientNetmask: params["netmask"] as? String ?? "",
            mtu: (params["mtu"] as? NSNumber)?.intValue ?? defaultMTU,
            serverAddress: serverAddress,
            serverRSDPort: rsdPort)
    }

    /// 在已建立的 TLS 流上完成 CDTunnel 握手，返回隧道参数。
    static func handshake(over stream: ByteStream, mtu: Int = defaultMTU) async throws -> TunnelInfo {
        try await stream.write(handshakeRequest(mtu: mtu))
        let header = try await stream.readExact(10)
        guard header.prefix(8) == magic else { throw TunnelError.badMagic }
        let len = (Int(header[8]) << 8) | Int(header[9])
        let body = try await stream.readExact(len)
        return try parseResponse(frame: header + body)
    }
}
