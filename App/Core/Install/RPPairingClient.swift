import Foundation
import CryptoKit

/// RPPairing 控制通道客户端（对齐 idevice RemotePairingClient）：
/// 握手（attemptPairVerify）→ pair-verify 或 pair-setup → 加密请求（createListener）。
/// 配对失败不自动重试：TLV8 Error / pairingRejectedWithError 时发 pairVerifyFailed 后抛错。
final class RPPairingClient {
    enum ClientError: LocalizedError {
        case handshakeFailed
        case pairVerifyFailed(String)
        case notPaired
        case badResponse(String)

        var errorDescription: String? {
            switch self {
            case .handshakeFailed: return "RPPairing 握手失败（设备未返回 handshake 响应）"
            case .pairVerifyFailed(let detail): return "配对验证失败：\(detail)"
            case .notPaired: return "尚未完成配对"
            case .badResponse(let detail): return "设备响应异常：\(detail)"
            }
        }
    }

    static let sendingHost = "LoopSign"

    private var stream: ByteStream
    /// 真机重连工厂：iOS 配对服务在 pair-verify 失败后结束连接，setup 须在新连接上进行。
    private var reconnectFactory: (() async throws -> ByteStream)?
    private var envelope = RPPairingEnvelope()
    private var encryptedSequence: UInt64 = 0
    private(set) var encryptionKey: Data?
    private var clientKey: Data?
    private var serverKey: Data?

    init(stream: ByteStream) {
        self.stream = stream
    }

    static func connect(host: String = LoopbackConstants.gateway,
                        port: UInt16 = UInt16(clamping: LoopbackConstants.rsdPort),
                        prepareLoopback: @escaping () async -> Void = {}) async throws -> RPPairingClient {
        // 默认本机链路：免回环直连优先（ldprobe 思路，见 DirectDeviceTransport），
        // 直连建连或握手任一失败自动回退回环隧道重试一次（0.4.2：49152 直连
        // 握手被 remotepairingd 本机来源检查重置；回退前经 prepareLoopback
        // 拉起内置 PacketTunnel）；重连沿用成功的路线。
        // 指定了非默认 host 时保持原行为，只走该 host。
        if host != LoopbackConstants.gateway {
            let stream = try await NWByteStream.connect(host: host, port: port)
            let client = RPPairingClient(stream: stream)
            client.reconnectFactory = { try await NWByteStream.connect(host: host, port: port) }
            try await client.handshake()
            return client
        }
        let client = try await DeviceTransport.connectWithHandshake(
            port: port, prepareLoopback: prepareLoopback) { stream in
            let client = RPPairingClient(stream: stream)
            try await client.handshake()
            return client
        }
        if DeviceTransport.preferredRoute == .loopback {
            client.reconnectFactory = {
                try await NWByteStream.connect(host: host, port: port)
            }
            AppLog.info("install", "控制通道路线：回环隧道")
        } else {
            client.reconnectFactory = { try await DirectDeviceTransport.connect(port: port) }
            AppLog.info("install", "控制通道路线：直连（免回环）")
        }
        return client
    }

    /// 关旧连接、建新连接并重新握手（信封与加密序号归零）。
    private func reconnect() async throws {
        guard let reconnectFactory else { return }
        stream.close()
        stream = try await reconnectFactory()
        envelope = RPPairingEnvelope()
        encryptedSequence = 0
        encryptionKey = nil
        clientKey = nil
        serverKey = nil
        try await handshake()
        AppLog.info("install", "预检后重连并握手成功")
    }

    func close() {
        stream.close()
    }

    // MARK: - 握手

    func handshake() async throws {
        try await stream.write(envelope.framePlain(payload: RPPairingEnvelope.handshakePayload()))
        let response = try await RPPairingEnvelope.readEnvelope(from: stream)
        guard let payload = RPPairingEnvelope.plainPayload(from: response),
              let responseDict = payload["response"] as? [String: Any],
              let one = responseDict["_1"] as? [String: Any],
              let handshake = one["handshake"] as? [String: Any],
              handshake["_0"] != nil else {
            throw ClientError.handshakeFailed
        }
        AppLog.info("install", "RPPairing 握手成功")
    }

    // MARK: - Pair-Verify

    func pairVerify(material: RpPairingMaterial) async throws {
        let hostPrivate = Curve25519.KeyAgreement.PrivateKey()
        let hostPublic = hostPrivate.publicKey.rawRepresentation
        try await sendPairingData(tlv: PairVerifyCrypto.buildM1(hostPublicKey: hostPublic), startNewSession: true)

        let m2 = try await receivePairingData()
        let devicePublicKey: Data
        do {
            let parsed = try PairVerifyCrypto.parseM2(m2)
            devicePublicKey = parsed.devicePublicKey
        } catch {
            try? await sendPairVerifyFailed()
            throw ClientError.pairVerifyFailed(error.localizedDescription)
        }

        let devicePublic = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: devicePublicKey)
        let shared = try hostPrivate.sharedSecretFromKeyAgreement(with: devicePublic)
        let sharedData = shared.withUnsafeBytes { Data($0) }
        let pairVerifyKey = PairVerifyCrypto.pairVerifyKey(sharedSecret: sharedData)

        let m3 = try PairVerifyCrypto.buildM3(
            material: material, hostPublicKey: hostPublic, devicePublicKey: devicePublicKey, pairVerifyKey: pairVerifyKey)
        try await sendPairingData(tlv: m3, startNewSession: false)

        let m4 = try await receivePairingData()
        do {
            try PairVerifyCrypto.checkM4(m4)
        } catch {
            try? await sendPairVerifyFailed()
            throw ClientError.pairVerifyFailed(error.localizedDescription)
        }

        establishMainKeys(sharedSecret: sharedData)
        AppLog.info("install", "pair-verify 成功")
    }

    // MARK: - Pair-Setup（本机配对）

    /// 发起本机配对：生成新材料 → 设备在设置里显示配对码 → pinProvider 取用户输入的码 →
    /// SRP 完成 → 注册材料 → 返回带 alt_irk 的材料。失败抛错，不自动重试。
    func pairSetup(pinProvider: () async throws -> String) async throws -> RpPairingMaterial {
        var material = RpPairingMaterial.generate(sendingHost: Self.sendingHost)
        AppLog.info("install", "pair-setup 开始：identifier=\(material.identifier)")

        // 设备状态机：attemptPairVerify 握手后须先做一次 pair-verify 预检（新配对必然被拒），
        // 否则直接 setup 会被关连接（真机实测 2026-12-17；idevice connect 同序）。
        do {
            try await pairVerify(material: material)
            AppLog.info("install", "pair-verify 预检通过（设备已认识此材料），无需 pair-setup")
            return material
        } catch ClientError.pairVerifyFailed {
            AppLog.info("install", "pair-verify 预检被拒（预期），转入 pair-setup")
            try await reconnect()
        }

        try await stream.write(envelope.framePlain(payload: RPPairingEnvelope.setupPairingDataPayload(
            tlv: PairSetupCrypto.buildM1(), sendingHost: Self.sendingHost, startNewSession: true)))

        let first = try await RPPairingEnvelope.readEnvelope(from: stream)
        guard let firstPayload = RPPairingEnvelope.plainPayload(from: first) else {
            throw ClientError.badResponse("pair-setup 首个响应缺明文载荷")
        }
        let consent = try RPPairingEnvelope.extractSetupConsent(from: firstPayload)
        let m2: Data
        var pinOverride: String?
        switch consent {
        case .awaitingUserConsent:
            pinOverride = "000000"
            m2 = try await receivePairingData()
        case .pairingData(let data):
            m2 = data
        }

        let (salt, serverPublicKey) = try PairSetupCrypto.parseM2(m2)
        AppLog.info("install", "pair-setup 收到 M2：salt \(salt.count) 字节，B \(serverPublicKey.count) 字节")

        guard let srp = PairSetupCrypto.SRPSession() else { throw PairSetupCrypto.SetupError.srpUnavailable }
        let publicKeyA = try srp.begin()
        let pin: String
        if let pinOverride {
            pin = pinOverride
        } else {
            pin = try await pinProvider()
        }
        let normalizedPin = String(pin.filter { $0.isNumber }.prefix(6))
        guard normalizedPin.count == 6 else {
            throw ClientError.badResponse("配对码应为 6 位数字")
        }
        let (proof, sessionKey) = try srp.process(salt: salt, serverPublicKey: serverPublicKey, pin: normalizedPin)

        try await stream.write(envelope.framePlain(payload: RPPairingEnvelope.setupPairingDataPayload(
            tlv: PairSetupCrypto.buildM3(publicKeyA: publicKeyA, proof: proof),
            sendingHost: Self.sendingHost, startNewSession: false)))

        let m4 = try await receivePairingData()
        let serverProof = try PairSetupCrypto.parseM4(m4)
        try srp.verifyServerProof(serverProof)
        AppLog.info("install", "pair-setup SRP 完成")

        let m5 = try PairSetupCrypto.buildM5(material: material, sessionKey: sessionKey, sendingHost: Self.sendingHost)
        try await stream.write(envelope.framePlain(payload: RPPairingEnvelope.setupPairingDataPayload(
            tlv: m5, sendingHost: Self.sendingHost, startNewSession: false)))

        let m6 = try await receivePairingData()
        let record = try PairSetupCrypto.parseM6(m6, sessionKey: sessionKey)
        material = RpPairingMaterial(
            privateKey: material.privateKey,
            publicKey: material.publicKey,
            identifier: material.identifier,
            altIRK: record.altIRK)
        establishMainKeys(sharedSecret: sessionKey)
        AppLog.info("install", "pair-setup 成功：设备 identifier=\(record.identifier ?? "未知")，alt_irk \(record.altIRK?.count ?? 0) 字节")
        return material
    }

    // MARK: - 加密请求

    func createListener() async throws -> UInt16 {
        guard let encryptionKey else { throw ClientError.notPaired }
        let request: [String: Any] = [
            "request": ["_0": ["createListener": [
                "key": encryptionKey.base64EncodedString(),
                "transportProtocolType": "tcp",
            ]]],
        ]
        let response = try await encryptedRequest(request)
        guard let createListener = response["createListener"] as? [String: Any],
              let port = (createListener["port"] as? NSNumber)?.uint16Value else {
            throw ClientError.badResponse("createListener 响应缺 port")
        }
        AppLog.info("install", "createListener 成功：端口 \(port)")
        return port
    }

    func encryptedRequest(_ request: [String: Any]) async throws -> [String: Any] {
        guard let clientKey, let serverKey else { throw ClientError.notPaired }
        let plaintext = try JSONSerialization.data(withJSONObject: request)
        let ciphertext = try PairVerifyCrypto.encryptStream(plaintext: plaintext, key: clientKey, sequence: encryptedSequence)
        try await stream.write(envelope.frameEncrypted(ciphertext: ciphertext))

        let response = try await RPPairingEnvelope.readEnvelope(from: stream)
        guard let responseCiphertext = RPPairingEnvelope.encryptedCiphertext(from: response) else {
            throw ClientError.badResponse("加密响应缺 streamEncrypted 数据")
        }
        let decrypted = try PairVerifyCrypto.decryptStream(
            ciphertext: responseCiphertext, key: serverKey, sequence: encryptedSequence)
        encryptedSequence += 1
        guard let json = try JSONSerialization.jsonObject(with: decrypted) as? [String: Any],
              let responseDict = json["response"] as? [String: Any],
              let one = responseDict["_1"] as? [String: Any] else {
            throw ClientError.badResponse("加密响应缺 response._1")
        }
        return one
    }

    // MARK: - 内部

    private func establishMainKeys(sharedSecret: Data) {
        encryptionKey = sharedSecret
        let keys = PairVerifyCrypto.mainKeys(sharedSecret: sharedSecret)
        clientKey = keys.client
        serverKey = keys.server
        encryptedSequence = 0
    }

    private func sendPairingData(tlv: Data, startNewSession: Bool) async throws {
        try await stream.write(envelope.framePlain(payload: RPPairingEnvelope.pairingDataPayload(
            tlv: tlv, startNewSession: startNewSession)))
    }

    private func receivePairingData() async throws -> Data {
        let response = try await RPPairingEnvelope.readEnvelope(from: stream)
        guard let payload = RPPairingEnvelope.plainPayload(from: response) else {
            throw ClientError.badResponse("pairingData 响应缺明文载荷")
        }
        return try RPPairingEnvelope.extractPairingData(from: payload)
    }

    private func sendPairVerifyFailed() async throws {
        try await stream.write(envelope.framePlain(payload: RPPairingEnvelope.pairVerifyFailedPayload()))
    }
}
