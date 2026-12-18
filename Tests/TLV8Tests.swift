import XCTest
@testable import LoopSign

final class TLV8Tests: XCTestCase {
    func testEncodeDecodeRoundtrip() throws {
        let items: [(TLV8.Tag, Data)] = [(.state, Data([0x01])), (.publicKey, Data(repeating: 0xAB, count: 32))]
        let encoded = TLV8.encode(items)
        XCTAssertEqual(encoded.prefix(3), Data([0x06, 0x01, 0x01]))
        let decoded = try TLV8.decode(encoded)
        XCTAssertEqual(decoded.count, 2)
        XCTAssertEqual(TLV8.value(decoded, tag: .publicKey), Data(repeating: 0xAB, count: 32))
    }

    func testSplitOver255() throws {
        let big = Data((0..<600).map { UInt8($0 % 251) })
        let encoded = TLV8.encode([(.encryptedData, big)])
        // 600 = 255 + 255 + 90 → 3 项，每项 2 字节头
        XCTAssertEqual(encoded.count, 600 + 6)
        let decoded = try TLV8.decode(encoded)
        XCTAssertEqual(decoded.count, 3)
        XCTAssertEqual(TLV8.value(decoded, tag: .encryptedData), big)
    }

    func testExact255NotSplit() throws {
        let value = Data(repeating: 0x11, count: 255)
        let encoded = TLV8.encode([(.signature, value)])
        XCTAssertEqual(encoded.count, 257)
        let decoded = try TLV8.decode(encoded)
        XCTAssertEqual(decoded.count, 1)
    }

    func testTruncatedThrows() {
        XCTAssertThrowsError(try TLV8.decode(Data([0x03, 0x20, 0x01])))
        XCTAssertThrowsError(try TLV8.decode(Data([0x03])))
    }

    func testEmptyValue() throws {
        let encoded = TLV8.encode([(.error, Data())])
        XCTAssertEqual(encoded, Data([0x07, 0x00]))
        let decoded = try TLV8.decode(encoded)
        XCTAssertTrue(TLV8.contains(decoded, tag: .error))
    }
}
