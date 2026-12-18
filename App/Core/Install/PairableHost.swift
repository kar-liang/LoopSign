import Foundation
import Network

/// iOS 27 设备发起配对的 responder（对齐 idevice PairableHost）：
/// Bonjour 广播 `_remotepairing-pairable-host._tcp`，用户在设置里点「与 LoopSign 配对」后
/// 系统连入，本机以 accessory 角色完成 SRP pair-setup，界面显示配对码由用户输回设置。
final class PairableHost {
    enum HostError: LocalizedError {
        case listenerFailed(String)
        case badHandshake
        case unexpectedState

        var errorDescription: String? {
            switch self {
            case .listenerFailed(let detail): return "配对服务启动失败：\(detail)"
            case .badHandshake: return "设备握手异常"
            case .unexpectedState: return "设备配对状态异常"
            }
        }
    }

    static let hostName = "LoopSign"
    static let hostModel = "Mac17,7"
    static let serviceType = "_remotepairing-pairable-host._tcp"

    private var listener: NWListener?
    private var envelope = RPPairingEnvelope()
    private let queue = DispatchQueue(label: "loopsign.pairablehost")

    /// 主机 mDNS 身份密钥（16 字节）：TXT authTag 与 M6 altIRK 必须一致，跨运行持久化。
    static var hostAltIRK: Data {
        let key = "install.pairableHostAltIRK"
        if let stored = UserDefaults.standard.data(forKey: key), stored.count == 16 {
            return stored
        }
        var bytes = Data(count: 16)
        _ = bytes.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
        UserDefaults.standard.set(bytes, forKey: key)
        return bytes
    }

    static var identifier: String {
        RpPairingMaterial.uuidV3DNS(name: hostName)
    }

    private func txtRecord() -> NWTXTRecord {
        let authTag = SipHash24.authTag(altIRK: Self.hostAltIRK, identifier: Self.identifier)
            .base64EncodedString()
        return NWTXTRecord([
            "name": Self.hostName,
            "identifier": Self.identifier,
            "authTag": authTag,
            "model": Self.hostModel,
            "flags": "1",
            "ver": "26",
            "minVer": "17",
        ])
    }

    /// 启动广播并等待设备连入完成一次配对；pinCallback 在生成配对码时回调（界面显示）。
    func runPairing(pinCallback: @escaping @Sendable (String) -> Void) async throws -> RpPairingMaterial {
        let material = RpPairingMaterial.generate(sendingHost: Self.hostName)
        let stream = try await acceptConnection()
        defer { stream.close(); stop() }
        let peer: PairSetupCrypto.PeerRecord
        do {
            peer = try await accept(stream: stream, material: material, pinCallback: pinCallback)
        } catch {
            AppLog.warn("install", "responder 退出：\(error.localizedDescription)")
            throw error
        }
        let paired = RpPairingMaterial(
            privateKey: material.privateKey,
            publicKey: material.publicKey,
            identifier: material.identifier,
            altIRK: peer.altIRK)
        AppLog.info("install", "设备发起配对完成：peer=\(peer.identifier ?? "?")")
        return paired
    }

    /// 在已建立的流上跑 responder 协议（runPairing 与离线测试共用）。
    func runResponder(stream: ByteStream, material: RpPairingMaterial,
                      pinCallback: @escaping @Sendable (String) -> Void) async throws -> PairSetupCrypto.PeerRecord {
        defer { stream.close() }
        return try await accept(stream: stream, material: material, pinCallback: pinCallback)
    }

    func stop() {
        listener?.cancel()
        listener = nil
    }

    private func acceptConnection() async throws -> ByteStream {
        let parameters = NWParameters.tcp
        parameters.includePeerToPeer = true
        let listener = try NWListener(using: parameters)
        self.listener = listener
        listener.service = NWListener.Service(
            name: Self.identifier, type: Self.serviceType, txtRecord: txtRecord())
        return try await withCheckedThrowingContinuation { continuation in
            let gate = ResumeGate()
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    AppLog.info("install", "配对服务已广播：\(Self.serviceType)（\(Self.identifier)）")
                case .failed(let error):
                    gate.resume(continuation, with: .failure(HostError.listenerFailed(error.localizedDescription)))
                default:
                    break
                }
            }
            listener.newConnectionHandler = { connection in
                // 配对完成前必须保持广播：设备连入后若服务消失会判定连接中断并放弃配对。
                // 监听器由 runPairing 在配对结束（成功或失败）后统一停掉。
                Task {
                    do {
                        let stream = try await NWByteStream.wrap(connection: connection)
                        if gate.resume(continuation, with: .success(stream)) {
                            AppLog.info("install", "设备已连入配对服务（广播保持到配对结束）")
                        } else {
                            AppLog.warn("install", "配对进行中收到额外连接，已拒绝")
                            stream.close()
                        }
                    } catch {
                        gate.resume(continuation, with: .failure(error))
                    }
                }
            }
            listener.start(queue: queue)
            queue.asyncAfter(deadline: .now() + 300) { [weak self] in
                gate.resume(continuation, with: .failure(HostError.listenerFailed("等待设备连入超时（5 分钟）")))
                self?.stop()
            }
        }
    }

    // MARK: - Responder 协议

    private func accept(stream: ByteStream, material: RpPairingMaterial,
                        pinCallback: @escaping @Sendable (String) -> Void) async throws -> PairSetupCrypto.PeerRecord {
        try await responderHandshake(stream: stream)

        let m1 = try await recvPairingTLV(stream: stream)
        let m1Items = try TLV8.decode(m1)
        guard TLV8.value(m1Items, tag: .state)?.first == 0x01 else { throw HostError.unexpectedState }

        guard let server = PairSetupCrypto.SRPServerSession() else {
            throw PairSetupCrypto.SetupError.srpUnavailable
        }
        var salt = Data(count: 16)
        _ = salt.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
        let pin = String(format: "%06d", Int.random(in: 0..<1_000_000))
        let publicKeyB = try server.begin(salt: salt, pin: pin)
        pinCallback(pin)
        AppLog.info("install", "pair-setup M1 收到，配对码已显示，等待用户在设置输码")
        try await sendPairingTLV(stream: stream,
                                 tlv: PairSetupCrypto.buildResponderM2(salt: salt, publicKeyB: publicKeyB))
        AppLog.info("install", "pair-setup M2 已发（B \(publicKeyB.count) 字节），等待设备输码后发 M3")

        let m3 = try await recvPairingTLV(stream: stream)
        let (publicKeyA, clientProof) = try PairSetupCrypto.parseResponderM3(m3)
        AppLog.info("install", "pair-setup M3 收到（A \(publicKeyA.count) 字节，证明 \(clientProof.count) 字节），校验中")
        let sessionKey: Data
        do {
            let (serverProof, key) = try server.verify(publicKeyA: publicKeyA, proof: clientProof)
            sessionKey = key
            try await sendPairingTLV(stream: stream, tlv: PairSetupCrypto.buildResponderM4(proof: serverProof))
            AppLog.info("install", "pair-setup M4 已发，等待设备 M5")
        } catch {
            AppLog.warn("install", "pair-setup SRP 校验失败：\(error.localizedDescription)")
            try? await sendPairingTLV(stream: stream, tlv: PairSetupCrypto.buildResponderM4Error())
            throw error
        }
        AppLog.info("install", "pair-setup SRP 完成（responder）")

        let m5 = try await recvPairingTLV(stream: stream)
        AppLog.info("install", "pair-setup M5 收到（\(m5.count) 字节），解密中")
        let peer = try PairSetupCrypto.parseResponderM5(m5, sessionKey: sessionKey)
        AppLog.info("install", "pair-setup M5 解密完成（peer 公钥 \(peer.publicKey?.count ?? 0) 字节，altIRK \(peer.altIRK?.count ?? 0) 字节）")
        let m6 = try PairSetupCrypto.buildResponderM6(
            material: material, sessionKey: sessionKey,
            hostAltIRK: Self.hostAltIRK, name: Self.hostName, model: Self.hostModel)
        try await sendPairingTLV(stream: stream, tlv: m6)
        AppLog.info("install", "pair-setup M6 已发")
        return peer
    }

    private func responderHandshake(stream: ByteStream) async throws {
        let request = try await RPPairingEnvelope.readEnvelope(from: stream)
        guard let payload = RPPairingEnvelope.plainPayload(from: request),
              let req = payload["request"] as? [String: Any],
              let zero = req["_0"] as? [String: Any],
              let handshake = zero["handshake"] as? [String: Any],
              let inner = handshake["_0"] as? [String: Any] else {
            throw HostError.badHandshake
        }
        if let options = inner["hostOptions"] as? [String: Any],
           (options["attemptPairVerify"] as? Bool) == true {
            throw HostError.badHandshake
        }
        let response: [String: Any] = [
            "response": [
                "forRequestIdentifier": 0,
                "_1": [
                    "handshake": [
                        "_0": [
                            "wireProtocolVersion": 26,
                            "minimumSupportedWireProtocolVersion": 8,
                            "deviceOptions": [
                                "allowsPairSetup": true,
                                "allowsPinlessPairing": false,
                                "allowsIncomingTunnelConnections": false,
                                "allowsUpgradeOfLockdownPairings": false,
                                "allowsSharingSensitiveInfo": false,
                            ],
                            "peerDeviceInfo": [
                                "udid": "",
                                "deviceKVSIncludesSensitiveInfo": false,
                                "identifier": "",
                                "name": Self.hostName,
                                "model": Self.hostModel,
                            ],
                        ],
                    ],
                ],
            ],
        ]
        try await stream.write(envelope.framePlain(payload: response, originatedBy: "device"))
        AppLog.info("install", "responder 握手完成")
    }

    private func sendPairingTLV(stream: ByteStream, tlv: Data) async throws {
        let payload: [String: Any] = [
            "event": ["_0": ["pairingData": ["_0": [
                "data": tlv.base64EncodedString(),
                "startNewSession": false,
                "kind": "setupManualPairing",
            ]]]],
        ]
        let frame = try envelope.framePlain(payload: payload, originatedBy: "device")
        try await stream.write(frame)
        AppLog.info("install", "responder 帧发送完成（TLV \(tlv.count) 字节，帧 \(frame.count) 字节）")
    }

    private func recvPairingTLV(stream: ByteStream) async throws -> Data {
        let envelope = try await RPPairingEnvelope.readEnvelope(from: stream)
        guard let payload = RPPairingEnvelope.plainPayload(from: envelope),
              let event = payload["event"] as? [String: Any],
              let zero = event["_0"] as? [String: Any],
              let pairingData = zero["pairingData"] as? [String: Any],
              let inner = pairingData["_0"] as? [String: Any],
              let base64 = inner["data"] as? String,
              let data = Data(base64Encoded: base64) else {
            throw HostError.unexpectedState
        }
        return data
    }
}
