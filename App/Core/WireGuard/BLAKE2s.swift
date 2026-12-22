import Foundation

/// BLAKE2s（RFC 7693）纯 Swift 实现。
///
/// CryptoKit 不提供 BLAKE2s，而 WireGuard 的 Noise_IKpsk2 握手在三处用到它：
/// 无键哈希（32 字节输出）、键控 MAC（mac1，16 字节输出）、HMAC-BLAKE2s（KDF 内部）。
/// 这里用一个参数化实现覆盖三者：`digestLength` 1...32，`key` 至多 32 字节。
enum BLAKE2s {
    private static let iv: [UInt32] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
    ]

    private static let sigma: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]
    ]

    /// 计算 BLAKE2s 摘要。`key` 非空时为键控模式（MAC）。
    static func hash(_ data: Data, digestLength: Int = 32, key: Data = Data()) -> Data {
        precondition((1...32).contains(digestLength), "BLAKE2s digest length must be 1...32")
        precondition(key.count <= 32, "BLAKE2s key must be at most 32 bytes")

        var h = iv
        // 参数块：digest_length | key_length<<8 | fanout(1)<<16 | depth(1)<<24
        h[0] ^= 0x0101_0000 ^ (UInt32(key.count) << 8) ^ UInt32(digestLength)

        // 输入流：键控时先喂一整块补零的键，再喂数据。
        var input = Data()
        if !key.isEmpty {
            input.append(key)
            input.append(Data(count: 64 - key.count))
        }
        input.append(data)

        // 逐块压缩；最后一块（哪怕恰好 64 字节）带 last 标志，计数器为已处理字节数。
        var offset = 0
        var counter: UInt64 = 0
        while true {
            let remaining = input.count - offset
            if remaining > 64 {
                counter += 64
                compress(&h, block: input.subdata(in: offset..<(offset + 64)), counter: counter, isLast: false)
                offset += 64
            } else {
                var block = Data(count: 64)
                if remaining > 0 {
                    block.replaceSubrange(0..<remaining, with: input.subdata(in: offset..<input.count))
                }
                counter += UInt64(remaining)
                compress(&h, block: block, counter: counter, isLast: true)
                break
            }
        }

        var out = Data()
        out.reserveCapacity(32)
        for word in h {
            out.append(UInt8(word & 0xFF))
            out.append(UInt8((word >> 8) & 0xFF))
            out.append(UInt8((word >> 16) & 0xFF))
            out.append(UInt8((word >> 24) & 0xFF))
        }
        return out.prefix(digestLength)
    }

    /// 拼接多段输入的无键哈希（握手 transcript 用）。
    static func hash(parts: [Data]) -> Data {
        var all = Data()
        for part in parts { all.append(part) }
        return hash(all)
    }

    /// HMAC-BLAKE2s（块长 64），WireGuard KDF 的内部构件。
    static func hmac(key: Data, parts: [Data]) -> Data {
        var keyBlock = Data(count: 64)
        let effectiveKey = key.count > 64 ? hash(key) : key
        keyBlock.replaceSubrange(0..<effectiveKey.count, with: effectiveKey)
        var inner = Data(keyBlock.map { $0 ^ 0x36 })
        for part in parts { inner.append(part) }
        var outer = Data(keyBlock.map { $0 ^ 0x5C })
        outer.append(hash(inner))
        return hash(outer)
    }

    // MARK: - Compression

    private static func compress(_ h: inout [UInt32], block: Data, counter: UInt64, isLast: Bool) {
        var m = [UInt32](repeating: 0, count: 16)
        for i in 0..<16 {
            let b = block.startIndex + i * 4
            m[i] = UInt32(block[b])
                | (UInt32(block[b + 1]) << 8)
                | (UInt32(block[b + 2]) << 16)
                | (UInt32(block[b + 3]) << 24)
        }
        var v = h + iv
        v[12] ^= UInt32(counter & 0xFFFF_FFFF)
        v[13] ^= UInt32(counter >> 32)
        if isLast { v[14] = ~v[14] }

        func g(_ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt32, _ y: UInt32) {
            v[a] = v[a] &+ v[b] &+ x
            v[d] = rotr(v[d] ^ v[a], 16)
            v[c] = v[c] &+ v[d]
            v[b] = rotr(v[b] ^ v[c], 12)
            v[a] = v[a] &+ v[b] &+ y
            v[d] = rotr(v[d] ^ v[a], 8)
            v[c] = v[c] &+ v[d]
            v[b] = rotr(v[b] ^ v[c], 7)
        }

        for round in 0..<10 {
            let s = sigma[round]
            g(0, 4, 8, 12, m[s[0]], m[s[1]])
            g(1, 5, 9, 13, m[s[2]], m[s[3]])
            g(2, 6, 10, 14, m[s[4]], m[s[5]])
            g(3, 7, 11, 15, m[s[6]], m[s[7]])
            g(0, 5, 10, 15, m[s[8]], m[s[9]])
            g(1, 6, 11, 12, m[s[10]], m[s[11]])
            g(2, 7, 8, 13, m[s[12]], m[s[13]])
            g(3, 4, 9, 14, m[s[14]], m[s[15]])
        }
        for i in 0..<8 {
            h[i] ^= v[i] ^ v[i + 8]
        }
    }

    private static func rotr(_ x: UInt32, _ n: UInt32) -> UInt32 {
        (x >> n) | (x << (32 - n))
    }
}
