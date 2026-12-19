import Foundation

/// ZIP 写入（stored 无压缩）：供 IPAModifier 重打包改过的 IPA。
/// zsign 对输入压缩方式不敏感，stored 足够且实现简单可靠。
enum ZipArchiveWriter {
    struct Entry {
        var name: String
        var data: Data
    }

    static func write(entries: [Entry], to url: URL) throws {
        let manager = FileManager.default
        manager.createFile(atPath: url.path, contents: nil)
        let handle = try FileHandle(forWritingTo: url)
        defer { try? handle.close() }

        var central = Data()
        var offset = 0
        for entry in entries {
            let nameData = Data(entry.name.utf8)
            let crc = CRC32.checksum(entry.data)
            var local = Data()
            local += le32(0x04034b50); local += le16(20); local += le16(0x0800); local += le16(0)
            local += le16(0); local += le16(0); local += le32(Int(crc))
            local += le32(entry.data.count); local += le32(entry.data.count)
            local += le16(nameData.count); local += le16(0)
            local += nameData
            try handle.write(contentsOf: local)
            try handle.write(contentsOf: entry.data)

            var cd = Data()
            cd += le32(0x02014b50); cd += le16(20); cd += le16(20); cd += le16(0x0800); cd += le16(0)
            cd += le16(0); cd += le16(0); cd += le32(Int(crc))
            cd += le32(entry.data.count); cd += le32(entry.data.count)
            cd += le16(nameData.count); cd += le16(0); cd += le16(0); cd += le16(0); cd += le16(0)
            cd += le32(0); cd += le32(offset)
            cd += nameData
            central += cd
            offset += local.count + entry.data.count
        }
        var eocd = Data()
        eocd += le32(0x06054b50); eocd += le16(0); eocd += le16(0)
        eocd += le16(entries.count); eocd += le16(entries.count)
        eocd += le32(central.count); eocd += le32(offset); eocd += le16(0)
        try handle.write(contentsOf: central)
        try handle.write(contentsOf: eocd)
    }

    private static func le16(_ v: Int) -> Data { var x = UInt16(v).littleEndian; return Data(bytes: &x, count: 2) }
    private static func le32(_ v: Int) -> Data { var x = UInt32(v).littleEndian; return Data(bytes: &x, count: 4) }
}

enum CRC32 {
    private static let table: [UInt32] = (0..<256).map { i -> UInt32 in
        var c = UInt32(i)
        for _ in 0..<8 { c = (c & 1) != 0 ? (0xEDB88320 ^ (c >> 1)) : (c >> 1) }
        return c
    }

    static func checksum(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0xFFFFFFFF
        for byte in data {
            crc = table[Int((crc ^ UInt32(byte)) & 0xFF)] ^ (crc >> 8)
        }
        return crc ^ 0xFFFFFFFF
    }
}
