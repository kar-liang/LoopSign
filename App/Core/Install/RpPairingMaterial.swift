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

    /// 生成新的配对材料：随机 Ed25519 密钥对 + identifier = UUIDv3(DNS, sendingHost)（idevice 规范）。
    static func generate(sendingHost: String) -> RpPairingMaterial {
        let key = Curve25519.Signing.PrivateKey()
        return RpPairingMaterial(
            privateKey: key.rawRepresentation,
            publicKey: key.publicKey.rawRepresentation,
            identifier: uuidV3DNS(name: sendingHost),
            altIRK: nil)
    }

    /// 序列化为 RP 配对文件 plist（XML）：public_key / private_key / identifier / alt_irk。
    func plistData() throws -> Data {
        var dict: [String: Any] = [
            "public_key": publicKey,
            "private_key": privateKey,
            "identifier": identifier,
        ]
        if let altIRK { dict["alt_irk"] = altIRK }
        return try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
    }

    static func uuidV3DNS(name: String) -> String {
        // DNS 命名空间 6ba7b810-9dad-11d1-80b4-00c04fd430c8
        let namespace: [UInt8] = [0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1,
                                  0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8]
        var md5 = Insecure.MD5()
        md5.update(data: Data(namespace))
        md5.update(data: Data(name.utf8))
        var bytes = [UInt8](md5.finalize())
        bytes[6] = (bytes[6] & 0x0F) | 0x30
        bytes[8] = (bytes[8] & 0x3F) | 0x80
        let hex = bytes.map { String(format: "%02x", $0) }.joined()
        let groups = [hex.prefix(8), hex.dropFirst(8).prefix(4), hex.dropFirst(12).prefix(4),
                      hex.dropFirst(16).prefix(4), hex.dropFirst(20).prefix(12)]
        return groups.joined(separator: "-")
    }

    func sign(_ data: Data) throws -> Data {
        try Curve25519.Signing.PrivateKey(rawRepresentation: privateKey).signature(for: data)
    }
}
