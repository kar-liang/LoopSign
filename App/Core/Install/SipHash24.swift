import Foundation

/// SipHash-2-4（mDNS authTag 用）：SipHash(key=altIRK, msg=identifier) 输出 8 字节 LE，
/// authTag 取前 6 字节逆序（对齐 idevice compute_auth_tag）。
enum SipHash24 {
    static func hash(key: Data, message: Data) -> UInt64 {
        precondition(key.count == 16)
        let k0 = key.withUnsafeBytes { $0.loadUnaligned(as: UInt64.self) }
        let k1 = key.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 8, as: UInt64.self) }
        var v0: UInt64 = 0x736f_6d65_7073_6575 ^ k0
        var v1: UInt64 = 0x646f_7261_6e64_6f6d ^ k1
        var v2: UInt64 = 0x6c79_6765_6e65_7261 ^ k0
        var v3: UInt64 = 0x7465_6462_7974_6573 ^ k1

        func round() {
            v0 = v0 &+ v1; v1 = (v1 << 13) | (v1 >> 51); v1 ^= v0; v0 = (v0 << 32) | (v0 >> 32)
            v2 = v2 &+ v3; v3 = (v3 << 16) | (v3 >> 48); v3 ^= v2
            v0 = v0 &+ v3; v3 = (v3 << 21) | (v3 >> 43); v3 ^= v0
            v2 = v2 &+ v1; v1 = (v1 << 17) | (v1 >> 47); v1 ^= v2; v2 = (v2 << 32) | (v2 >> 32)
        }

        let bytes = [UInt8](message)
        var index = 0
        while index + 8 <= bytes.count {
            var word: UInt64 = 0
            for offset in 0..<8 { word |= UInt64(bytes[index + offset]) << (8 * offset) }
            v3 ^= word
            round(); round()
            v0 ^= word
            index += 8
        }
        var last: UInt64 = UInt64(bytes.count & 0xff) << 56
        for offset in 0..<(bytes.count - index) {
            last |= UInt64(bytes[index + offset]) << (8 * offset)
        }
        v3 ^= last
        round(); round()
        v0 ^= last
        v2 ^= 0xff
        round(); round(); round(); round()
        return v0 ^ v1 ^ v2 ^ v3
    }

    /// 6 字节 authTag（base64 前的原始字节）。
    static func authTag(altIRK: Data, identifier: String) -> Data {
        let output = hash(key: altIRK, message: Data(identifier.utf8))
        let le = (0..<8).map { UInt8((output >> (8 * $0)) & 0xff) }
        return Data((0..<6).map { le[5 - $0] })
    }
}
