import Foundation
import CryptoKit

/// RP 配对文件材料（idevice RpPairingFile 规范字段）：
/// private_key 32B Ed25519 私钥种子、public_key 32B、identifier 非空、alt_irk 16B 可选。
/// 解析时做别名归一化（e_private_key/e_public_key），归一化后严格校验；
/// 只含 host_public_key/udid 而无私钥的文件直接拒绝。日志只打键名与长度，永不打键值。
struct RpPairingMaterial: Equatable {
    let privateKey: Data
    let publicKey: Data
    let identifier: String
    let altIRK: Data?

    enum MaterialError: LocalizedError, Equatable {
        case notPlist
        case missingField(String)
        case invalidLength(field: String, actual: Int, expected: Int)
        case publicKeyMismatch
        case emptyIdentifier

        var errorDescription: String? {
            switch self {
            case .notPlist:
                return "配对文件不是有效的 plist。"
            case .missingField(let field):
                return "配对文件缺少必需字段 \(field)，不是完整的 RP 配对文件。"
            case .invalidLength(let field, let actual, let expected):
                return "配对文件字段 \(field) 长度应为 \(expected) 字节，实际 \(actual) 字节。"
            case .publicKeyMismatch:
                return "配对文件公钥与私钥派生不一致，文件可能损坏或串文件。"
            case .emptyIdentifier:
                return "配对文件 identifier 为空。"
            }
        }
    }

    static func parse(_ data: Data) throws -> RpPairingMaterial {
        guard let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            throw MaterialError.notPlist
        }
        return try parse(plist: plist)
    }

    static func parse(plist: [String: Any]) throws -> RpPairingMaterial {
        func field(_ canonical: String, alias: String) -> Data? {
            (plist[canonical] as? Data) ?? (plist[alias] as? Data)
        }

        guard let privateKey = field("private_key", alias: "e_private_key") else {
            AppLog.warn("install", "配对文件缺 private_key；现有键：\(plist.keys.sorted().joined(separator: ","))")
            throw MaterialError.missingField("private_key")
        }
        guard privateKey.count == 32 else {
            throw MaterialError.invalidLength(field: "private_key", actual: privateKey.count, expected: 32)
        }
        guard let publicKey = field("public_key", alias: "e_public_key") else {
            throw MaterialError.missingField("public_key")
        }
        guard publicKey.count == 32 else {
            throw MaterialError.invalidLength(field: "public_key", actual: publicKey.count, expected: 32)
        }
        guard let identifier = plist["identifier"] as? String else {
            throw MaterialError.missingField("identifier")
        }
        guard !identifier.isEmpty else { throw MaterialError.emptyIdentifier }

        // 公钥必须与私钥派生一致，防损坏/串文件。
        let derived = try Curve25519.Signing.PrivateKey(rawRepresentation: privateKey).publicKey.rawRepresentation
        guard derived == publicKey else { throw MaterialError.publicKeyMismatch }

        var altIRK = plist["alt_irk"] as? Data
        if let alt = altIRK, alt.count != 16 {
            AppLog.warn("install", "alt_irk 长度 \(alt.count)（期望 16），M2 不使用，忽略")
            altIRK = nil
        }

        return RpPairingMaterial(privateKey: privateKey, publicKey: publicKey, identifier: identifier, altIRK: altIRK)
    }

    /// Ed25519 签名（pair-verify M3 证明）。
    func sign(_ data: Data) throws -> Data {
        try Curve25519.Signing.PrivateKey(rawRepresentation: privateKey).signature(for: data)
    }
}
