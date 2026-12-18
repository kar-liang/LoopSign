import Foundation

/// TLV8 编解码（HomeKit/RPPairing 配对数据格式）：
/// 每项 Type(1B) + Length(1B) + Data；值超过 255 字节拆成多个同 Type 项，解码拼接。
enum TLV8 {
    enum Tag: UInt8 {
        case method = 0x00
        case identifier = 0x01
        case salt = 0x02
        case publicKey = 0x03
        case proof = 0x04
        case encryptedData = 0x05
        case state = 0x06
        case error = 0x07
        case signature = 0x0A
        case info = 0x11
    }

    enum TLV8Error: LocalizedError {
        case truncated

        var errorDescription: String? { "TLV8 数据截断" }
    }

    static func encode(_ items: [(Tag, Data)]) -> Data {
        var out = Data()
        for (tag, value) in items {
            var rest = value
            repeat {
                let chunk = rest.prefix(255)
                out.append(tag.rawValue)
                out.append(UInt8(chunk.count))
                out.append(chunk)
                rest = rest.dropFirst(chunk.count)
            } while !rest.isEmpty
        }
        return out
    }

    /// 解码为原始项序列（不合并同 Type）。
    static func decode(_ data: Data) throws -> [(Tag, Data)] {
        var items: [(Tag, Data)] = []
        var index = data.startIndex
        while index < data.endIndex {
            guard data.distance(from: index, to: data.endIndex) >= 2 else { throw TLV8Error.truncated }
            let rawTag = data[index]
            let length = Int(data[data.index(after: index)])
            let valueStart = data.index(index, offsetBy: 2)
            guard data.distance(from: valueStart, to: data.endIndex) >= length else { throw TLV8Error.truncated }
            let valueEnd = data.index(valueStart, offsetBy: length)
            if let tag = Tag(rawValue: rawTag) {
                items.append((tag, Data(data[valueStart..<valueEnd])))
            } else {
                // 未知 Type 原样保留为 info 占位会污染语义；按协议忽略未知项但仍推进游标。
                AppLog.warn("install", "TLV8 未知 Type 0x\(String(rawTag, radix: 16))，已忽略")
            }
            index = valueEnd
        }
        return items
    }

    /// 拼接所有同 Type 项的值（拆项合并）。
    static func value(_ items: [(Tag, Data)], tag: Tag) -> Data? {
        let parts = items.filter { $0.0 == tag }.map { $0.1 }
        guard !parts.isEmpty else { return nil }
        return parts.reduce(Data(), +)
    }

    static func contains(_ items: [(Tag, Data)], tag: Tag) -> Bool {
        items.contains { $0.0 == tag }
    }
}
