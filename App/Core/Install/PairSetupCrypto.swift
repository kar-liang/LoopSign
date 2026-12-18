import Foundation
import CryptoKit

/// Pair-Setup（本机配对）密码学，对齐 idevice remote_pairing pair()：
/// M1(Method=0,State=1) → M2(Salt,B) → SRP-3072 → M3(State=3,A,Proof) → M4(Proof) →
/// M5(State=5, PS-Msg05 加密的 Identifier/PublicKey/Signature/Info) → M6(PS-Msg06 设备记录)。
enum PairSetupCrypto {
    enum SetupError: LocalizedError, Equatable {
        case srpUnavailable
        case srpFailed
        case serverProofMismatch
        case missingSaltOrPublicKey
        case deviceError
        case malformedTLV8
        case decryptFailed
        case missingDeviceRecord

        var errorDescription: String? {
            switch self {
            case .srpUnavailable: return "SRP 引擎不可用（OpenSSL 未链接）"
            case .srpFailed: return "SRP 计算失败"
            case .serverProofMismatch: return "设备 SRP 证明校验失败（配对码可能不对）"
            case .missingSaltOrPublicKey: return "设备响应缺少 Salt 或 PublicKey"
            case .deviceError: return "设备拒绝了配对（TLV8 Error）"
            case .malformedTLV8: return "设备响应 TLV8 格式异常"
            case .decryptFailed: return "设备配对记录解密失败"
            case .missingDeviceRecord: return "设备响应缺少配对记录"
            }
        }
    }

    struct PeerRecord {
        var identifier: String?
        var publicKey: Data?
        var altIRK: Data?
        var info: [String: Any]
    }

    // MARK: - SRP-3072 封装（C 引擎 ls_ps_*）

    final class SRPSession {
        private var context: UnsafeMutableRawPointer?

        init?() {
            context = ls_ps_create()
            if context == nil { return nil }
        }

        deinit {
            if let context { ls_ps_destroy(context) }
        }

        func begin(ephemeral: Data? = nil) throws -> Data {
            guard let context else { throw SetupError.srpUnavailable }
            var buffer = Data(count: 384)
            var length = 0
            let ok: Int32
            if let ephemeral {
                ok = ephemeral.withUnsafeBytes { eph in
                    buffer.withUnsafeMutableBytes { out in
                        ls_ps_begin_with_ephemeral(context,
                                                   eph.bindMemory(to: UInt8.self).baseAddress, ephemeral.count,
                                                   out.bindMemory(to: UInt8.self).baseAddress, 384, &length)
                    }
                }
            } else {
                ok = buffer.withUnsafeMutableBytes { out in
                    ls_ps_begin(context, out.bindMemory(to: UInt8.self).baseAddress, 384, &length)
                }
            }
            guard ok == 1, length > 0 else { throw SetupError.srpFailed }
            return Data(buffer.prefix(length))
        }

        func process(salt: Data, serverPublicKey: Data, pin: String) throws -> (proof: Data, key: Data) {
            guard let context else { throw SetupError.srpUnavailable }
            let pinBytes = Data(pin.utf8)
            var m1 = Data(count: 64)
            var key = Data(count: 64)
            let ok: Int32 = salt.withUnsafeBytes { saltPtr in
                serverPublicKey.withUnsafeBytes { bPtr in
                    pinBytes.withUnsafeBytes { pinPtr in
                        m1.withUnsafeMutableBytes { m1Out in
                            key.withUnsafeMutableBytes { keyOut in
                                ls_ps_process(context,
                                              saltPtr.bindMemory(to: UInt8.self).baseAddress, salt.count,
                                              bPtr.bindMemory(to: UInt8.self).baseAddress, serverPublicKey.count,
                                              pinPtr.bindMemory(to: UInt8.self).baseAddress, pinBytes.count,
                                              m1Out.bindMemory(to: UInt8.self).baseAddress,
                                              keyOut.bindMemory(to: UInt8.self).baseAddress)
                            }
                        }
                    }
                }
            }
            guard ok == 1 else { throw SetupError.srpFailed }
            return (m1, key)
        }

        func verifyServerProof(_ proof: Data) throws {
            guard let context else { throw SetupError.srpUnavailable }
            let ok: Int32 = proof.withUnsafeBytes { ptr in
                ls_ps_verify_m2(context, ptr.bindMemory(to: UInt8.self).baseAddress, proof.count)
            }
            guard ok == 1 else { throw SetupError.serverProofMismatch }
        }
    }

    /// SRP-3072 服务器侧（设备发起配对的 responder 角色用）：begin 生成 B，verify 校验客户端证明。
    final class SRPServerSession {
        private var context: UnsafeMutableRawPointer?

        init?() {
            context = ls_ps_server_create()
            if context == nil { return nil }
        }

        deinit {
            if let context { ls_ps_server_destroy(context) }
        }

        func begin(salt: Data, pin: String) throws -> Data {
            // 设备要求 B 恰好 384 字节（对齐 idevice responder）：不足就换临时私钥重试；
            // 每次重试用全新 C 上下文，避免二次 begin 污染上下文状态。
            for _ in 0..<64 {
                if let context { ls_ps_server_destroy(context) }
                context = ls_ps_server_create()
                guard context != nil else { throw SetupError.srpUnavailable }
                let publicKeyB = try beginOnce(salt: salt, pin: pin)
                if publicKeyB.count == 384 { return publicKeyB }
            }
            throw SetupError.srpFailed
        }

        private func beginOnce(salt: Data, pin: String) throws -> Data {
            guard let context else { throw SetupError.srpUnavailable }
            var ephemeral = Data(count: 32)
            let status = ephemeral.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
            guard status == errSecSuccess else { throw SetupError.srpFailed }
            var buffer = Data(count: 384)
            var length = 0
            let capacity = buffer.count
            let pinData = Data(pin.utf8)
            let ok: Int32 = salt.withUnsafeBytes { saltPtr in
                pinData.withUnsafeBytes { pinPtr in
                    ephemeral.withUnsafeBytes { ephPtr in
                        buffer.withUnsafeMutableBytes { out in
                            ls_ps_server_begin(context,
                                               saltPtr.bindMemory(to: UInt8.self).baseAddress, salt.count,
                                               pinPtr.bindMemory(to: UInt8.self).baseAddress, pinData.count,
                                               ephPtr.bindMemory(to: UInt8.self).baseAddress, ephemeral.count,
                                               out.bindMemory(to: UInt8.self).baseAddress, capacity, &length)
                        }
                    }
                }
            }
            print("srp-server-begin ok=\(ok) length=\(length)")
            guard ok == 1, length > 0 else { throw SetupError.srpFailed }
            return buffer.prefix(length)
        }

        /// 校验客户端证明 M1；通过返回 (M2, 会话密钥 K)，失败抛 serverProofMismatch。
        func verify(publicKeyA: Data, proof: Data) throws -> (proof: Data, key: Data) {
            guard let context else { throw SetupError.srpUnavailable }
            var m2 = Data(count: 64)
            var key = Data(count: 64)
            let ok: Int32 = publicKeyA.withUnsafeBytes { aPtr in
                proof.withUnsafeBytes { proofPtr in
                    m2.withUnsafeMutableBytes { m2Out in
                        key.withUnsafeMutableBytes { keyOut in
                            ls_ps_server_verify(context,
                                                aPtr.bindMemory(to: UInt8.self).baseAddress, publicKeyA.count,
                                                proofPtr.bindMemory(to: UInt8.self).baseAddress, proof.count,
                                                m2Out.bindMemory(to: UInt8.self).baseAddress,
                                                keyOut.bindMemory(to: UInt8.self).baseAddress)
                        }
                    }
                }
            }
            guard ok == 1 else { throw SetupError.serverProofMismatch }
            return (m2, key)
        }
    }

    // MARK: - Responder（设备发起配对）报文

    static func buildResponderM2(salt: Data, publicKeyB: Data) -> Data {
        TLV8.encode([(.state, Data([0x02])), (.salt, salt), (.publicKey, publicKeyB)])
    }

    static func parseResponderM3(_ tlv: Data) throws -> (publicKeyA: Data, proof: Data) {
        let items: [(TLV8.Tag, Data)]
        do {
            items = try TLV8.decode(tlv)
        } catch {
            throw SetupError.malformedTLV8
        }
        if TLV8.contains(items, tag: .error) { throw SetupError.deviceError }
        guard TLV8.value(items, tag: .state)?.first == 0x03,
              let publicKeyA = TLV8.value(items, tag: .publicKey), !publicKeyA.isEmpty,
              let proof = TLV8.value(items, tag: .proof), !proof.isEmpty else {
            throw SetupError.missingSaltOrPublicKey
        }
        return (publicKeyA, proof)
    }

    static func buildResponderM4(proof: Data) -> Data {
        TLV8.encode([(.state, Data([0x04])), (.proof, proof)])
    }

    static func buildResponderM4Error() -> Data {
        TLV8.encode([(.state, Data([0x04])), (.error, Data([0x02]))])
    }

    /// M5（设备身份）：PS-Msg05 解密后提取设备记录（含 altIRK）。
    static func parseResponderM5(_ tlv: Data, sessionKey: Data) throws -> PeerRecord {
        let items: [(TLV8.Tag, Data)]
        do {
            items = try TLV8.decode(tlv)
        } catch {
            throw SetupError.malformedTLV8
        }
        if TLV8.contains(items, tag: .error) { throw SetupError.deviceError }
        guard TLV8.value(items, tag: .state)?.first == 0x05,
              let encrypted = TLV8.value(items, tag: .encryptedData), !encrypted.isEmpty else {
            throw SetupError.missingDeviceRecord
        }
        let setupKey = hkdfSHA512(ikm: sessionKey, salt: Data("Pair-Setup-Encrypt-Salt".utf8), info: "Pair-Setup-Encrypt-Info")
        let plaintext: Data
        do {
            plaintext = try PairVerifyCrypto.chachaDecrypt(
                key: setupKey, nonce: PairVerifyCrypto.pvNonce("PS-Msg05"), ciphertext: encrypted)
        } catch {
            throw SetupError.decryptFailed
        }
        let recordItems: [(TLV8.Tag, Data)]
        do {
            recordItems = try TLV8.decode(plaintext)
        } catch {
            throw SetupError.malformedTLV8
        }
        var info: [String: Any] = [:]
        if let infoData = TLV8.value(recordItems, tag: .info),
           let decoded = try? OPACK.decode(infoData),
           let dict = decoded as? [String: Any] {
            info = dict
        }
        return PeerRecord(
            identifier: TLV8.value(recordItems, tag: .identifier).map { String(decoding: $0, as: UTF8.self) },
            publicKey: TLV8.value(recordItems, tag: .publicKey),
            altIRK: info["altIRK"] as? Data,
            info: info)
    }

    /// M6（本机身份）：Accessory 签名 + OPACK 信息，PS-Msg06 加密；条目序 EncryptedData → State。
    static func buildResponderM6(material: RpPairingMaterial, sessionKey: Data,
                                 hostAltIRK: Data, name: String, model: String) throws -> Data {
        let setupKey = hkdfSHA512(ikm: sessionKey, salt: Data("Pair-Setup-Encrypt-Salt".utf8), info: "Pair-Setup-Encrypt-Info")
        let accessoryX = hkdfSHA512(ikm: sessionKey, salt: Data("Pair-Setup-Accessory-Sign-Salt".utf8), info: "Pair-Setup-Accessory-Sign-Info")
        let signBuffer = accessoryX + Data(material.identifier.utf8) + material.publicKey
        let signature = try material.sign(signBuffer)
        let info: [String: Any] = [
            "altIRK": hostAltIRK,
            "btAddr": "11:22:33:44:55:66",
            "mac": Data([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]),
            "remotepairing_serial_number": "AAAAAAAAAAAA",
            "accountID": material.identifier,
            "remotepairing_udid": "",
            "model": model,
            "name": name,
        ]
        let subTLV = TLV8.encode([
            (.identifier, Data(material.identifier.utf8)),
            (.publicKey, material.publicKey),
            (.signature, signature),
            (.info, OPACK.encode(info)),
        ])
        let ciphertext = try PairVerifyCrypto.chachaEncrypt(
            key: setupKey, nonce: PairVerifyCrypto.pvNonce("PS-Msg06"), plaintext: subTLV)
        return TLV8.encode([(.encryptedData, ciphertext), (.state, Data([0x06]))])
    }

    // MARK: - 报文构造

    static func buildM1() -> Data {
        TLV8.encode([(.method, Data([0x00])), (.state, Data([0x01]))])
    }

    static func parseM2(_ tlv: Data) throws -> (salt: Data, serverPublicKey: Data) {
        let items: [(TLV8.Tag, Data)]
        do {
            items = try TLV8.decode(tlv)
        } catch {
            throw SetupError.malformedTLV8
        }
        if TLV8.contains(items, tag: .error) { throw SetupError.deviceError }
        guard let salt = TLV8.value(items, tag: .salt), !salt.isEmpty,
              let publicKey = TLV8.value(items, tag: .publicKey), !publicKey.isEmpty else {
            throw SetupError.missingSaltOrPublicKey
        }
        return (salt, publicKey)
    }

    static func buildM3(publicKeyA: Data, proof: Data) -> Data {
        TLV8.encode([(.state, Data([0x03])), (.publicKey, publicKeyA), (.proof, proof)])
    }

    static func parseM4(_ tlv: Data) throws -> Data {
        let items: [(TLV8.Tag, Data)]
        do {
            items = try TLV8.decode(tlv)
        } catch {
            throw SetupError.malformedTLV8
        }
        if TLV8.contains(items, tag: .error) { throw SetupError.deviceError }
        guard let proof = TLV8.value(items, tag: .proof) else { throw SetupError.missingSaltOrPublicKey }
        return proof
    }

    /// M5：setup 密钥派生 + Controller 签名 + OPACK 设备信息，PS-Msg05 加密。
    static func buildM5(material: RpPairingMaterial, sessionKey: Data, sendingHost: String) throws -> Data {
        let setupKey = hkdfSHA512(ikm: sessionKey, salt: Data("Pair-Setup-Encrypt-Salt".utf8), info: "Pair-Setup-Encrypt-Info")
        let signSalt = hkdfSHA512(ikm: sessionKey, salt: Data("Pair-Setup-Controller-Sign-Salt".utf8), info: "Pair-Setup-Controller-Sign-Info")
        let signBuffer = signSalt + Data(material.identifier.utf8) + material.publicKey
        let signature = try material.sign(signBuffer)
        let deviceInfo: [String: Any] = [
            "altIRK": Data([0xe9, 0xe8, 0x2d, 0xc0, 0x6a, 0x49, 0x79, 0x6b, 0x56, 0x6f, 0x54, 0x00, 0x19, 0xb1, 0xc7, 0x7b]),
            "btAddr": "11:22:33:44:55:66",
            "mac": Data([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]),
            "remotepairing_serial_number": "AAAAAAAAAAAA",
            "accountID": material.identifier,
            "model": "computer-model",
            "name": sendingHost,
        ]
        let subTLV = TLV8.encode([
            (.identifier, Data(material.identifier.utf8)),
            (.publicKey, material.publicKey),
            (.signature, signature),
            (.info, OPACK.encode(deviceInfo)),
        ])
        let ciphertext = try PairVerifyCrypto.chachaEncrypt(
            key: setupKey, nonce: PairVerifyCrypto.pvNonce("PS-Msg05"), plaintext: subTLV)
        return TLV8.encode([(.encryptedData, ciphertext), (.state, Data([0x05]))])
    }

    /// M6：PS-Msg06 解密设备配对记录，提取 alt_irk。
    static func parseM6(_ tlv: Data, sessionKey: Data) throws -> PeerRecord {
        let items: [(TLV8.Tag, Data)]
        do {
            items = try TLV8.decode(tlv)
        } catch {
            throw SetupError.malformedTLV8
        }
        if TLV8.contains(items, tag: .error) { throw SetupError.deviceError }
        guard let encrypted = TLV8.value(items, tag: .encryptedData), !encrypted.isEmpty else {
            throw SetupError.missingDeviceRecord
        }
        let setupKey = hkdfSHA512(ikm: sessionKey, salt: Data("Pair-Setup-Encrypt-Salt".utf8), info: "Pair-Setup-Encrypt-Info")
        let plaintext: Data
        do {
            plaintext = try PairVerifyCrypto.chachaDecrypt(
                key: setupKey, nonce: PairVerifyCrypto.pvNonce("PS-Msg06"), ciphertext: encrypted)
        } catch {
            throw SetupError.decryptFailed
        }
        let recordItems: [(TLV8.Tag, Data)]
        do {
            recordItems = try TLV8.decode(plaintext)
        } catch {
            throw SetupError.malformedTLV8
        }
        var info: [String: Any] = [:]
        if let infoData = TLV8.value(recordItems, tag: .info),
           let decoded = try? OPACK.decode(infoData),
           let dict = decoded as? [String: Any] {
            info = dict
        }
        return PeerRecord(
            identifier: TLV8.value(recordItems, tag: .identifier).map { String(decoding: $0, as: UTF8.self) },
            publicKey: TLV8.value(recordItems, tag: .publicKey),
            altIRK: info["altIRK"] as? Data,
            info: info)
    }

    private static func hkdfSHA512(ikm: Data, salt: Data, info: String) -> Data {
        let key = HKDF<SHA512>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm),
                                         salt: salt,
                                         info: Data(info.utf8),
                                         outputByteCount: 32)
        return key.withUnsafeBytes { Data($0) }
    }
}
