import Foundation

/// RPPairing socket 信封编解码：
/// 帧 = "RPPairing"(9B) || u16 BE 长度 || JSON。
/// 明文载荷在 message.plain._0；加密密文 base64 在 message.streamEncrypted._0。
/// sequenceNumber 是信封层计数器（明文与加密共用，从 0 起，每发一条 +1），
/// 与加密层 nonce 的序号是两个独立计数器。
struct RPPairingEnvelope {
    private(set) var sequenceNumber: Int = 0

    enum EnvelopeError: LocalizedError {
        case badMagic
        case malformedJSON
        case missingPayload

        var errorDescription: String? {
            switch self {
            case .badMagic: return "RPPairing 帧头异常"
            case .malformedJSON: return "RPPairing 信封 JSON 异常"
            case .missingPayload: return "RPPairing 信封缺少载荷"
            }
        }
    }

    static let magic = Data("RPPairing".utf8)

    mutating func framePlain(payload: [String: Any], originatedBy: String = "host") throws -> Data {
        let envelope: [String: Any] = [
            "message": ["plain": ["_0": payload]],
            "originatedBy": originatedBy,
            "sequenceNumber": sequenceNumber
        ]
        sequenceNumber += 1
        return try Self.frame(envelope: envelope)
    }

    mutating func frameEncrypted(ciphertext: Data) throws -> Data {
        let envelope: [String: Any] = [
            "message": ["streamEncrypted": ["_0": ciphertext.base64EncodedString()]],
            "originatedBy": "host",
            "sequenceNumber": sequenceNumber
        ]
        sequenceNumber += 1
        return try Self.frame(envelope: envelope)
    }

    static func frame(envelope: [String: Any]) throws -> Data {
        let json = try JSONSerialization.data(withJSONObject: envelope)
        var frame = magic
        var length = UInt16(json.count).bigEndian
        withUnsafeBytes(of: &length) { frame.append(contentsOf: $0) }
        frame.append(json)
        return frame
    }

    /// 从字节流读一帧并解析信封 JSON。整帧 30s 超时：设备静默时不无限挂起
    /// （2026-12-18 真机前审计：这是安装路径上唯一的无界等待）。
    static func readEnvelope(from stream: ByteStream) async throws -> [String: Any] {
        try await withStreamTimeout(30, stream: stream, label: "RPPairing 读帧") {
            try await readEnvelopeUnbounded(from: stream)
        }
    }

    private static func readEnvelopeUnbounded(from stream: ByteStream) async throws -> [String: Any] {
        let magic = try await stream.readExact(9)
        guard magic == Self.magic else {
            AppLog.error("install", "RPPairing 帧头异常：\(magic.map { String(format: "%02x", $0) }.joined())")
            throw EnvelopeError.badMagic
        }
        let lengthData = try await stream.readExact(2)
        let length = Int(lengthData[0]) << 8 | Int(lengthData[1])
        let json = try await stream.readExact(length)
        guard let envelope = try? JSONSerialization.jsonObject(with: json) as? [String: Any] else {
            throw EnvelopeError.malformedJSON
        }
        return envelope
    }

    /// 明文载荷（message.plain._0）；加密信封返回 nil。
    static func plainPayload(from envelope: [String: Any]) -> [String: Any]? {
        guard let message = envelope["message"] as? [String: Any],
              let plain = message["plain"] as? [String: Any] else { return nil }
        return plain["_0"] as? [String: Any]
    }

    /// 加密密文（message.streamEncrypted._0 的 base64 解码）；明文信封返回 nil。
    static func encryptedCiphertext(from envelope: [String: Any]) -> Data? {
        guard let message = envelope["message"] as? [String: Any],
              let encrypted = message["streamEncrypted"] as? [String: Any],
              let base64 = encrypted["_0"] as? String else { return nil }
        return Data(base64Encoded: base64)
    }

    // MARK: - 请求载荷构造（对齐 idevice）

    static func handshakePayload() -> [String: Any] {
        ["request": ["_0": ["handshake": ["_0": [
            "hostOptions": ["attemptPairVerify": true],
            "wireProtocolVersion": 19
        ]]]]]
    }

    static func pairingDataPayload(tlv: Data, startNewSession: Bool) -> [String: Any] {
        ["event": ["_0": ["pairingData": ["_0": [
            "data": tlv.base64EncodedString(),
            "kind": "verifyManualPairing",
            "startNewSession": startNewSession
        ]]]]]
    }

    static func pairVerifyFailedPayload() -> [String: Any] {
        ["event": ["_0": ["pairVerifyFailed": [String: Any]()]]]
    }


    /// pair-setup 载荷：kind=setupManualPairing，携带 sendingHost（设置里显示的配对主机名）。
    static func setupPairingDataPayload(tlv: Data, sendingHost: String, startNewSession: Bool) -> [String: Any] {
        ["event": ["_0": ["pairingData": ["_0": [
            "data": tlv.base64EncodedString(),
            "kind": "setupManualPairing",
            "sendingHost": sendingHost,
            "startNewSession": startNewSession
        ]]]]]
    }

    /// pair-setup 首个响应事件分类：设备拒绝 / 等待用户同意（tvOS 路径）/ 直接带 pairingData。
    enum SetupConsent {
        case awaitingUserConsent
        case pairingData(Data)
    }

    static func extractSetupConsent(from payload: [String: Any]) throws -> SetupConsent {
        guard let event = payload["event"] as? [String: Any],
              let event0 = event["_0"] as? [String: Any] else { throw EnvelopeError.missingPayload }
        if let rejected = event0["pairingRejectedWithError"] as? [String: Any] {
            let detail = ((rejected["wrappedError"] as? [String: Any])?["userInfo"] as? [String: Any])?["NSLocalizedDescription"] as? String
            throw RPPairingRejectedError(detail: detail ?? "设备拒绝配对")
        }
        if event0["awaitingUserConsent"] != nil {
            return .awaitingUserConsent
        }
        guard let pairingData = event0["pairingData"] as? [String: Any],
              let inner = pairingData["_0"] as? [String: Any],
              let base64 = inner["data"] as? String,
              let tlv = Data(base64Encoded: base64) else { throw EnvelopeError.missingPayload }
        return .pairingData(tlv)
    }

    /// 从明文载荷取 pairingData 的 TLV8；pairingRejectedWithError 时抛错详情。
    static func extractPairingData(from payload: [String: Any]) throws -> Data {
        guard let event = payload["event"] as? [String: Any],
              let event0 = event["_0"] as? [String: Any] else { throw EnvelopeError.missingPayload }
        if let rejected = event0["pairingRejectedWithError"] as? [String: Any] {
            let detail = ((rejected["wrappedError"] as? [String: Any])?["userInfo"] as? [String: Any])?["NSLocalizedDescription"] as? String
            throw RPPairingRejectedError(detail: detail ?? "设备拒绝配对")
        }
        guard let pairingData = event0["pairingData"] as? [String: Any],
              let inner = pairingData["_0"] as? [String: Any],
              let base64 = inner["data"] as? String,
              let tlv = Data(base64Encoded: base64) else { throw EnvelopeError.missingPayload }
        return tlv
    }
}

struct RPPairingRejectedError: LocalizedError {
    let detail: String
    var errorDescription: String? { detail }
}
