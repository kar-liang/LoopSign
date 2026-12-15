import Foundation
import Compression

enum ZipReadError: LocalizedError {
    case notAZip
    case entryNotFound(String)
    case unsupportedCompression(UInt16)
    case inflateFailed

    var errorDescription: String? {
        switch self {
        case .notAZip: return "不是有效的 ZIP 归档。"
        case .entryNotFound(let name): return "归档内找不到 \(name)。"
        case .unsupportedCompression(let method): return "不支持的压缩方式（\(method)）。"
        case .inflateFailed: return "解压条目失败。"
        }
    }
}

struct ZipEntry: Equatable {
    let name: String
    let compressionMethod: UInt16
    let compressedSize: UInt32
    let uncompressedSize: UInt32
    let localHeaderOffset: UInt32
}

/// 只读 ZIP 解析器：按中央目录定位条目，支持 stored / deflate。
/// 用于从 IPA 里直接取 Info.plist 等文件，无需整体解包。
final class ZipArchiveReader {
    private let data: Data
    private(set) var entries: [ZipEntry] = []
    private var index: [String: ZipEntry] = [:]

    init(url: URL) throws {
        self.data = try Data(contentsOf: url, options: [.mappedIfSafe])
        try parseCentralDirectory()
    }

    init(data: Data) throws {
        self.data = data
        try parseCentralDirectory()
    }

    func entry(named name: String) -> ZipEntry? { index[name] }

    func firstEntry(where predicate: (ZipEntry) -> Bool) -> ZipEntry? {
        entries.first(where: predicate)
    }

    func read(_ entry: ZipEntry) throws -> Data {
        let offset = Int(entry.localHeaderOffset)
        guard offset + 30 <= data.count, le32(offset) == 0x04034b50 else {
            throw ZipReadError.notAZip
        }
        let nameLength = Int(le16(offset + 26))
        let extraLength = Int(le16(offset + 28))
        let payloadStart = offset + 30 + nameLength + extraLength
        let payloadEnd = payloadStart + Int(entry.compressedSize)
        guard payloadEnd <= data.count, payloadStart <= payloadEnd else {
            throw ZipReadError.inflateFailed
        }
        let compressed = data.subdata(in: payloadStart..<payloadEnd)

        switch entry.compressionMethod {
        case 0:
            return compressed
        case 8:
            return try inflate(compressed, expectedSize: Int(entry.uncompressedSize))
        default:
            throw ZipReadError.unsupportedCompression(entry.compressionMethod)
        }
    }

    func read(named name: String) throws -> Data {
        guard let entry = index[name] else { throw ZipReadError.entryNotFound(name) }
        return try read(entry)
    }

    // MARK: - Parsing

    private func parseCentralDirectory() throws {
        guard data.count >= 22 else { throw ZipReadError.notAZip }
        let maxComment = 65535
        let searchStart = max(0, data.count - maxComment - 22)
        var eocd: Int?
        var cursor = data.count - 22
        while cursor >= searchStart {
            if le32(cursor) == 0x06054b50 {
                eocd = cursor
                break
            }
            cursor -= 1
        }
        guard let eocd else { throw ZipReadError.notAZip }

        let entryCount = Int(le16(eocd + 10))
        var pointer = Int(le32(eocd + 16))
        entries.reserveCapacity(entryCount)

        for _ in 0..<entryCount {
            guard pointer + 46 <= data.count, le32(pointer) == 0x02014b50 else { break }
            let method = le16(pointer + 10)
            let compressedSize = le32(pointer + 20)
            let uncompressedSize = le32(pointer + 24)
            let nameLength = Int(le16(pointer + 28))
            let extraLength = Int(le16(pointer + 30))
            let commentLength = Int(le16(pointer + 32))
            let localOffset = le32(pointer + 42)
            let nameStart = pointer + 46
            guard nameStart + nameLength <= data.count else { break }
            let name = String(decoding: data.subdata(in: nameStart..<(nameStart + nameLength)), as: UTF8.self)
            let entry = ZipEntry(name: name,
                                 compressionMethod: method,
                                 compressedSize: compressedSize,
                                 uncompressedSize: uncompressedSize,
                                 localHeaderOffset: localOffset)
            entries.append(entry)
            index[name] = entry
            pointer = nameStart + nameLength + extraLength + commentLength
        }
    }

    // MARK: - Inflate

    private func inflate(_ compressed: Data, expectedSize: Int) throws -> Data {
        if expectedSize <= 0 { return Data() }
        var destination = [UInt8](repeating: 0, count: expectedSize)
        let decoded: Int = compressed.withUnsafeBytes { sourceBuffer in
            destination.withUnsafeMutableBytes { destinationBuffer in
                guard let sourcePointer = sourceBuffer.bindMemory(to: UInt8.self).baseAddress,
                      let destinationPointer = destinationBuffer.bindMemory(to: UInt8.self).baseAddress else {
                    return 0
                }
                return compression_decode_buffer(destinationPointer,
                                                 expectedSize,
                                                 sourcePointer,
                                                 compressed.count,
                                                 nil,
                                                 COMPRESSION_ZLIB)
            }
        }
        guard decoded > 0 else { throw ZipReadError.inflateFailed }
        return Data(destination.prefix(decoded))
    }

    // MARK: - Little-endian helpers

    private func le16(_ offset: Int) -> UInt16 {
        UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
    }

    private func le32(_ offset: Int) -> UInt32 {
        UInt32(data[offset])
            | (UInt32(data[offset + 1]) << 8)
            | (UInt32(data[offset + 2]) << 16)
            | (UInt32(data[offset + 3]) << 24)
    }
}
