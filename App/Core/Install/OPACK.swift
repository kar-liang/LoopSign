import Foundation

/// OPACK 编解码（pair-setup M5/M6 的 Info 字段格式，对齐 idevice opack.rs）。
/// 值域：字典 / 数组 / 字符串 / 数据 / 布尔 / 整数 / 浮点；解码支持回引用（0xA0 起）。
enum OPACK {
    enum OPACKError: LocalizedError {
        case truncated
        case unsupportedTag(UInt8)
        case backReferenceOutOfRange(Int)
        case trailingBytes(Int)
        case notUTF8

        var errorDescription: String? {
            switch self {
            case .truncated: return "OPACK 数据截断"
            case .unsupportedTag(let tag): return "OPACK 不支持的标记 0x\(String(tag, radix: 16))"
            case .backReferenceOutOfRange(let index): return "OPACK 回引用越界：\(index)"
            case .trailingBytes(let count): return "OPACK 尾部多余 \(count) 字节"
            case .notUTF8: return "OPACK 字符串不是 UTF-8"
            }
        }
    }

    // MARK: - 编码（字典按键排序，保证可复现）

    static func encode(_ value: Any) -> Data {
        var out = Data()
        encode(value, into: &out)
        return out
    }

    private static func encode(_ value: Any, into out: inout Data) {
        switch value {
        case let dict as [String: Any]:
            let count = dict.count
            if count < 15 {
                out.append(UInt8(0xE0 + count))
            } else {
                out.append(0xEF)
            }
            for key in dict.keys.sorted() {
                encode(key, into: &out)
                encode(dict[key]!, into: &out)
            }
            if count > 14 { out.append(0x03) }
        case let array as [Any]:
            let count = array.count
            if count < 15 {
                out.append(UInt8(0xD0 + count))
            } else {
                out.append(0xDF)
            }
            for item in array { encode(item, into: &out) }
            if count > 14 { out.append(0x03) }
        case let bool as Bool:
            out.append(bool ? 0x01 : 0x02)
        case let int as Int:
            encodeUnsigned(UInt64(bitPattern: Int64(int)), into: &out)
        case let int as UInt64:
            encodeUnsigned(int, into: &out)
        case let double as Double:
            let float = Float(double)
            if Double(float) == double {
                out.append(0x35)
                var bits = float.bitPattern.bigEndian
                withUnsafeBytes(of: &bits) { out.append(contentsOf: $0) }
            } else {
                out.append(0x36)
                var bits = double.bitPattern.bigEndian
                withUnsafeBytes(of: &bits) { out.append(contentsOf: $0) }
            }
        case let string as String:
            let bytes = Data(string.utf8)
            encodeSized(bytes, inlineBase: 0x40, u8Tag: 0x61, u16Tag: 0x62, u32Tag: 0x63, u64Tag: 0x64, into: &out)
        case let data as Data:
            encodeSized(data, inlineBase: 0x70, u8Tag: 0x91, u16Tag: 0x92, u32Tag: 0x93, u64Tag: 0x94, into: &out)
        default:
            break
        }
    }

    private static func encodeUnsigned(_ value: UInt64, into out: inout Data) {
        if value <= 0x27 {
            out.append(UInt8(value) + 8)
        } else if value <= UInt64(UInt8.max) {
            out.append(0x30)
            out.append(UInt8(value))
        } else if value <= UInt64(UInt32.max) {
            out.append(0x32)
            var le = UInt32(value).littleEndian
            withUnsafeBytes(of: &le) { out.append(contentsOf: $0) }
        } else {
            out.append(0x33)
            var le = value.littleEndian
            withUnsafeBytes(of: &le) { out.append(contentsOf: $0) }
        }
    }

    private static func encodeSized(_ bytes: Data, inlineBase: UInt8, u8Tag: UInt8, u16Tag: UInt8, u32Tag: UInt8, u64Tag: UInt8, into out: inout Data) {
        let length = bytes.count
        if length <= 0x20 {
            out.append(inlineBase + UInt8(length))
        } else if length <= 0xFF {
            out.append(u8Tag)
            out.append(UInt8(length))
        } else if length <= 0xFFFF {
            out.append(u16Tag)
            var le = UInt16(length).littleEndian
            withUnsafeBytes(of: &le) { out.append(contentsOf: $0) }
        } else if length <= 0xFFFF_FFFF {
            out.append(u32Tag)
            var le = UInt32(length).littleEndian
            withUnsafeBytes(of: &le) { out.append(contentsOf: $0) }
        } else {
            out.append(u64Tag)
            var le = UInt64(length).littleEndian
            withUnsafeBytes(of: &le) { out.append(contentsOf: $0) }
        }
        out.append(bytes)
    }

    // MARK: - 解码（回引用表：标量按首次出现顺序登记，重复值不重复登记）

    static func decode(_ data: Data) throws -> Any {
        var reader = Reader(data: data)
        let value = try reader.readValue()
        guard reader.remaining == 0 else { throw OPACKError.trailingBytes(reader.remaining) }
        return value
    }

    private struct Reader {
        let data: Data
        var offset = 0
        var objects: [Any] = []

        var remaining: Int { data.count - offset }

        mutating func readByte() throws -> UInt8 {
            guard offset < data.count else { throw OPACKError.truncated }
            defer { offset += 1 }
            return data[data.startIndex + offset]
        }

        mutating func readBytes(_ count: Int) throws -> Data {
            guard remaining >= count else { throw OPACKError.truncated }
            let start = data.startIndex + offset
            offset += count
            return Data(data[start..<(start + count)])
        }

        mutating func remember(_ value: Any) -> Any {
            if !objects.contains(where: { String(describing: $0) == String(describing: value) && type(of: $0) == type(of: value) }) {
                objects.append(value)
            }
            return value
        }

        mutating func readValue() throws -> Any {
            let tag = try readByte()
            switch tag {
            case 0x01: return true
            case 0x02: return false
            case 0x08...0x2F: return Int(tag - 8)
            case 0x30: return remember(Int(try readByte()))
            case 0x31:
                let bytes = try readBytes(2)
                return remember(Int(UInt16(littleEndian: bytes.withUnsafeBytes { $0.load(as: UInt16.self) })))
            case 0x32:
                let bytes = try readBytes(4)
                return remember(Int(UInt32(littleEndian: bytes.withUnsafeBytes { $0.load(as: UInt32.self) })))
            case 0x33:
                let bytes = try readBytes(8)
                return remember(UInt64(littleEndian: bytes.withUnsafeBytes { $0.load(as: UInt64.self) }))
            case 0x35:
                let bytes = try readBytes(4)
                let bits = UInt32(bigEndian: bytes.withUnsafeBytes { $0.load(as: UInt32.self) })
                return remember(Double(Float(bitPattern: bits)))
            case 0x36:
                let bytes = try readBytes(8)
                let bits = UInt64(bigEndian: bytes.withUnsafeBytes { $0.load(as: UInt64.self) })
                return remember(Double(bitPattern: bits))
            case 0x40...0x64:
                let length = try readSizedLength(tag: tag, inlineBase: 0x40, u8Tag: 0x61, u16Tag: 0x62, u32Tag: 0x63, u64Tag: 0x64)
                let bytes = try readBytes(length)
                guard let string = String(data: bytes, encoding: .utf8) else { throw OPACKError.notUTF8 }
                return remember(string)
            case 0x70...0x94:
                let length = try readSizedLength(tag: tag, inlineBase: 0x70, u8Tag: 0x91, u16Tag: 0x92, u32Tag: 0x93, u64Tag: 0x94)
                return remember(try readBytes(length))
            case 0xA0...0xC0:
                return try lookup(Int(tag - 0xA0))
            case 0xC1...0xC4:
                let index: Int
                switch tag {
                case 0xC1: index = Int(try readByte())
                case 0xC2:
                    let bytes = try readBytes(2)
                    index = Int(UInt16(littleEndian: bytes.withUnsafeBytes { $0.load(as: UInt16.self) }))
                case 0xC3:
                    let bytes = try readBytes(4)
                    index = Int(UInt32(littleEndian: bytes.withUnsafeBytes { $0.load(as: UInt32.self) }))
                default:
                    let bytes = try readBytes(8)
                    index = Int(UInt64(littleEndian: bytes.withUnsafeBytes { $0.load(as: UInt64.self) }))
                }
                return try lookup(index)
            case 0xD0...0xDE:
                return try readArray(count: Int(tag - 0xD0))
            case 0xDF:
                return try readArray(count: nil)
            case 0xE0...0xEE:
                return try readDictionary(count: Int(tag - 0xE0))
            case 0xEF:
                return try readDictionary(count: nil)
            default:
                throw OPACKError.unsupportedTag(tag)
            }
        }

        mutating func readSizedLength(tag: UInt8, inlineBase: UInt8, u8Tag: UInt8, u16Tag: UInt8, u32Tag: UInt8, u64Tag: UInt8) throws -> Int {
            switch tag {
            case inlineBase..<u8Tag: return Int(tag - inlineBase)
            case u8Tag: return Int(try readByte())
            case u16Tag:
                let bytes = try readBytes(2)
                return Int(UInt16(littleEndian: bytes.withUnsafeBytes { $0.load(as: UInt16.self) }))
            case u32Tag:
                let bytes = try readBytes(4)
                return Int(UInt32(littleEndian: bytes.withUnsafeBytes { $0.load(as: UInt32.self) }))
            case u64Tag:
                let bytes = try readBytes(8)
                return Int(UInt64(littleEndian: bytes.withUnsafeBytes { $0.load(as: UInt64.self) }))
            default:
                throw OPACKError.unsupportedTag(tag)
            }
        }

        mutating func lookup(_ index: Int) throws -> Any {
            guard objects.indices.contains(index) else { throw OPACKError.backReferenceOutOfRange(index) }
            return objects[index]
        }

        mutating func readArray(count: Int?) throws -> [Any] {
            var items: [Any] = []
            if let count {
                for _ in 0..<count { items.append(try readValue()) }
            } else {
                while true {
                    guard offset < data.count else { throw OPACKError.truncated }
                    if data[data.startIndex + offset] == 0x03 { offset += 1; break }
                    items.append(try readValue())
                }
            }
            return items
        }

        mutating func readDictionary(count: Int?) throws -> [String: Any] {
            var dict: [String: Any] = [:]
            func readPair() throws {
                let key = try readValue()
                let value = try readValue()
                if let key = key as? String { dict[key] = value }
            }
            if let count {
                for _ in 0..<count { try readPair() }
            } else {
                while true {
                    guard offset < data.count else { throw OPACKError.truncated }
                    if data[data.startIndex + offset] == 0x03 { offset += 1; break }
                    try readPair()
                }
            }
            return dict
        }
    }
}
