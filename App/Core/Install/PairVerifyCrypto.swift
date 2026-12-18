import Foundation
import CryptoKit

/// Pair-Verify 密码学（对齐 idevice remote_pairing）：
/// X25519 临时交换 → 原始共享秘密作主密钥材料（HKDF 派生值仅用于 M3）→ Ed25519 签名证明（M3，PV-Msg03 加密）；
/// 配对后控制通道主密钥 ClientEncrypt-main / ServerEncrypt-main，nonce = 序号 u64 LE || 4 字节 0。
enum PairVerifyCrypto {
    enum CryptoError: LocalizedError, Equatable {
        case deviceError
        case missingDevicePublicKey(actual: Int)
        case malformedTLV8
        case decryptFailed

        var errorDescription: String? {
            switch self {
            case .deviceError: return "设备拒绝了配对验证（TLV8 Error）"
            case .missingDevicePublicKey(let actual): return "设备响应缺少有效的 PublicKey（实际 \(actual) 字节）"
            case .malformedTLV8: return "设备响应 TLV8 格式异常"
            case .decryptFailed: return "控制通道解密失败"
            }
        }
    }

    // MARK: - 密钥派生

    /// pair-verify 专用密钥（仅 M3 加密与设备证明解密）。
    /// 注意：主通道密钥与隧道 PSK 用的是原始共享秘密本身，不是这个派生值（idevice 源码核对，2026-12-17）。
    static func pairVerifyKey(sharedSecret: Data) -> Data {
        let key = HKDF<SHA512>.deriveKey(inputKeyMaterial: SymmetricKey(data: sharedSecret),
                                         salt: Data("Pair-Verify-Encrypt-Salt".utf8),
                                         info: Data("Pair-Verify-Encrypt-Info".utf8),
                                         outputByteCount: 32)
        return key.withUnsafeBytes { Data($0) }
    }

    /// 主通道双向密钥：从原始共享秘密派生（salt 为空）。
    static func mainKeys(sharedSecret: Data) -> (client: Data, server: Data) {
        func derive(_ info: String) -> Data {
            let key = HKDF<SHA512>.deriveKey(inputKeyMaterial: SymmetricKey(data: sharedSecret),
                                             salt: Data(),
                                             info: Data(info.utf8),
                                             outputByteCount: 32)
            return key.withUnsafeBytes { Data($0) }
        }
        return (derive("ClientEncrypt-main"), derive("ServerEncrypt-main"))
    }

    // MARK: - M1 / M2 / M3

    static func buildM1(hostPublicKey: Data) -> Data {
        TLV8.encode([(.state, Data([0x01])), (.publicKey, hostPublicKey)])
    }

    /// 解析 M2：拼接 PublicKey 与 EncryptedData；出现 Error 项抛 deviceError。
    static func parseM2(_ tlv: Data) throws -> (devicePublicKey: Data, encryptedData: Data) {
        let items: [(TLV8.Tag, Data)]
        do {
            items = try TLV8.decode(tlv)
        } catch {
            throw CryptoError.malformedTLV8
        }
        if TLV8.contains(items, tag: .error) { throw CryptoError.deviceError }
        let devicePublicKey = TLV8.value(items, tag: .publicKey) ?? Data()
        guard devicePublicKey.count == 32 else {
            throw CryptoError.missingDevicePublicKey(actual: devicePublicKey.count)
        }
        let encrypted = TLV8.value(items, tag: .encryptedData) ?? Data()
        return (devicePublicKey, encrypted)
    }

    /// M4 判定：含 Error 项即失败；无 Error 即成功（idevice 不显式校验 State 值）。
    static func checkM4(_ tlv: Data) throws {
        let items: [(TLV8.Tag, Data)]
        do {
            items = try TLV8.decode(tlv)
        } catch {
            throw CryptoError.malformedTLV8
        }
        if TLV8.contains(items, tag: .error) { throw CryptoError.deviceError }
    }

    /// 构造 M3：sign_buffer = hostPub || identifier || devicePub，Ed25519 签名；
    /// 子 TLV8(Identifier, Signature) 以 PV-Msg03 nonce 加密；外层 State=3 + EncryptedData。
    static func buildM3(material: RpPairingMaterial, hostPublicKey: Data, devicePublicKey: Data, pairVerifyKey: Data) throws -> Data {
        let signBuffer = hostPublicKey + Data(material.identifier.utf8) + devicePublicKey
        let signature = try material.sign(signBuffer)
        let subTLV = TLV8.encode([(.identifier, Data(material.identifier.utf8)), (.signature, signature)])
        let ciphertext = try chachaEncrypt(key: pairVerifyKey, nonce: pvNonce("PV-Msg03"), plaintext: subTLV)
        return TLV8.encode([(.state, Data([0x03])), (.encryptedData, ciphertext)])
    }

    /// 诊断用：尝试解密设备证明（PV-Msg02）。失败返回 nil，不作通过门槛。
    static func decryptDeviceProof(encryptedData: Data, pairVerifyKey: Data) -> (identifier: String, signature: Data)? {
        guard let plaintext = try? chachaDecrypt(key: pairVerifyKey, nonce: pvNonce("PV-Msg02"), ciphertext: encryptedData),
              let items = try? TLV8.decode(plaintext),
              let identifierData = TLV8.value(items, tag: .identifier),
              let signature = TLV8.value(items, tag: .signature) else { return nil }
        return (String(decoding: identifierData, as: UTF8.self), signature)
    }

    static func pvNonce(_ label: String) -> Data {
        Data([0, 0, 0, 0]) + Data(label.utf8)
    }

    // MARK: - 控制通道加密层

    static func streamNonce(sequence: UInt64) -> Data {
        var nonce = Data(count: 12)
        var le = sequence.littleEndian
        withUnsafeBytes(of: &le) { nonce.replaceSubrange(0..<8, with: $0) }
        return nonce
    }

    static func encryptStream(plaintext: Data, key: Data, sequence: UInt64) throws -> Data {
        try chachaEncrypt(key: key, nonce: streamNonce(sequence: sequence), plaintext: plaintext)
    }

    static func decryptStream(ciphertext: Data, key: Data, sequence: UInt64) throws -> Data {
        do {
            return try chachaDecrypt(key: key, nonce: streamNonce(sequence: sequence), ciphertext: ciphertext)
        } catch {
            throw CryptoError.decryptFailed
        }
    }

    // MARK: - ChaCha20-Poly1305（密文 = ciphertext || tag，nonce 不上送）

    static func chachaEncrypt(key: Data, nonce: Data, plaintext: Data) throws -> Data {
        let sealed = try ChaChaPoly.seal(plaintext, using: SymmetricKey(data: key), nonce: ChaChaPoly.Nonce(data: nonce))
        return sealed.ciphertext + sealed.tag
    }

    static func chachaDecrypt(key: Data, nonce: Data, ciphertext: Data) throws -> Data {
        guard ciphertext.count >= 16 else { throw CryptoError.decryptFailed }
        let body = ciphertext.dropLast(16)
        let tag = ciphertext.suffix(16)
        let box = try ChaChaPoly.SealedBox(nonce: ChaChaPoly.Nonce(data: nonce), ciphertext: body, tag: tag)
        return try ChaChaPoly.open(box, using: SymmetricKey(data: key))
    }
}
