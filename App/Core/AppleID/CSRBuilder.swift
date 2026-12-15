import Foundation
import Security

/// ID 签所需的本地密钥与 CSR（PKCS#10）生成。
///
/// 流程：生成 RSA-2048 私钥（留在本机钥匙串）→ 导出公钥 → 组 PKCS#10 DER → 用私钥签名。
/// 之后把 CSR 提交给 Apple 换取开发证书，私钥永不离开设备。
enum CSRBuilder {

    enum KeyError: LocalizedError {
        case generationFailed(String)
        case exportFailed(String)
        case signingFailed(String)

        var errorDescription: String? {
            switch self {
            case .generationFailed(let message): return "生成签名密钥失败：\(message)"
            case .exportFailed(let message): return "导出公钥失败：\(message)"
            case .signingFailed(let message): return "CSR 签名失败：\(message)"
            }
        }
    }

    // MARK: - Key management

    /// 从钥匙串取回或新建 RSA-2048 私钥。返回私钥与 PKCS#1 PEM 文本。
    static func loadOrCreateKey(tag: String, label: String) throws -> (key: SecKey, pem: String) {
        if let existing = loadKey(tag: tag), let pem = try? exportPrivateKeyPEM(existing) {
            return (existing, pem)
        }

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: Data(tag.utf8),
                kSecAttrLabel as String: label,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            ]
        ]

        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            let message = (error?.takeRetainedValue() as Error?)?.localizedDescription ?? "未知错误"
            throw KeyError.generationFailed(message)
        }
        return (key, try exportPrivateKeyPEM(key))
    }

    static func loadKey(tag: String) -> SecKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecReturnRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else { return nil }
        return (result as! SecKey)
    }

    static func deleteKey(tag: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrApplicationTag as String: Data(tag.utf8)
        ]
        SecItemDelete(query as CFDictionary)
    }

    static func exportPrivateKeyPEM(_ key: SecKey) throws -> String {
        var error: Unmanaged<CFError>?
        guard let der = SecKeyCopyExternalRepresentation(key, &error) as Data? else {
            let message = (error?.takeRetainedValue() as Error?)?.localizedDescription ?? "未知错误"
            throw KeyError.exportFailed(message)
        }
        return pem(der, title: "RSA PRIVATE KEY")
    }

    static func publicKeyDER(of key: SecKey) throws -> Data {
        guard let publicKey = SecKeyCopyPublicKey(key) else {
            throw KeyError.exportFailed("无法派生公钥")
        }
        var error: Unmanaged<CFError>?
        guard let der = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            let message = (error?.takeRetainedValue() as Error?)?.localizedDescription ?? "未知错误"
            throw KeyError.exportFailed(message)
        }
        return der
    }

    // MARK: - CSR

    /// 生成 PKCS#10 Certificate Signing Request（PEM）。
    static func makeCSR(privateKey: SecKey, commonName: String) throws -> String {
        let publicKeyData = try publicKeyDER(of: privateKey)

        // CertificationRequestInfo
        let algorithm = derSequence([
            derOID([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]),   // rsaEncryption
            derNull()
        ])
        let commonNameAttribute = derSequence([
            derOID([0x55, 0x04, 0x03]),                                       // commonName (2.5.4.3)
            derUTF8String(commonName)
        ])
        let subject = derSequence([derSet([commonNameAttribute])])
        let subjectPublicKeyInfo = derSequence([algorithm, derBitString(publicKeyData)])
        let attributes = der(0xA0, Data())                                    // [0] IMPLICIT SET OF Attribute（空）
        let requestInfo = derSequence([
            derInteger(0),
            subject,
            subjectPublicKeyInfo,
            attributes
        ])

        var error: Unmanaged<CFError>?
        guard let signatureCF = SecKeyCreateSignature(privateKey,
                                                      .rsaSignatureMessagePKCS1v15SHA256,
                                                      requestInfo as CFData,
                                                      &error) else {
            let message = (error?.takeRetainedValue() as Error?)?.localizedDescription ?? "未知错误"
            throw KeyError.signingFailed(message)
        }
        let signature = signatureCF as Data

        let signatureAlgorithm = derSequence([
            derOID([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]),   // sha256WithRSAEncryption
            derNull()
        ])
        let csr = derSequence([requestInfo, signatureAlgorithm, derBitString(signature)])
        return pem(csr, title: "CERTIFICATE REQUEST")
    }

    // MARK: - DER primitives

    private static func der(_ tag: UInt8, _ content: Data) -> Data {
        var output = Data([tag])
        let length = content.count
        if length < 0x80 {
            output.append(UInt8(length))
        } else if length <= 0xFF {
            output.append(0x81)
            output.append(UInt8(length))
        } else {
            output.append(0x82)
            output.append(UInt8((length >> 8) & 0xFF))
            output.append(UInt8(length & 0xFF))
        }
        output.append(content)
        return output
    }

    private static func derSequence(_ items: [Data]) -> Data {
        der(0x30, items.reduce(Data()) { $0 + $1 })
    }

    private static func derSet(_ items: [Data]) -> Data {
        der(0x31, items.reduce(Data()) { $0 + $1 })
    }

    private static func derOID(_ bytes: [UInt8]) -> Data {
        der(0x06, Data(bytes))
    }

    private static func derNull() -> Data {
        Data([0x05, 0x00])
    }

    private static func derInteger(_ value: Int) -> Data {
        der(0x02, Data([UInt8(value & 0xFF)]))
    }

    private static func derUTF8String(_ string: String) -> Data {
        der(0x0C, Data(string.utf8))
    }

    private static func derBitString(_ data: Data) -> Data {
        der(0x03, Data([0x00]) + data)
    }

    private static func pem(_ der: Data, title: String) -> String {
        let base64 = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN \(title)-----\n\(base64)\n-----END \(title)-----\n"
    }
}
