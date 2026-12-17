import XCTest
@testable import LoopSign

/// OPACK 向量：独立实现（Python）生成；回引用样本模拟真机编码。
final class OPACKTests: XCTestCase {

    private func data(_ hex: String) -> Data {
        var bytes = [UInt8]()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            bytes.append(UInt8(hex[index..<next], radix: 16)!)
            index = next
        }
        return Data(bytes)
    }

    func testDeviceInfoEncodeMatchesVector() {
        let info: [String: Any] = [
            "altIRK": data("e9e82dc06a49796b566f540019b1c77b"),
            "btAddr": "11:22:33:44:55:66",
            "mac": data("112233445566"),
            "remotepairing_serial_number": "AAAAAAAAAAAA",
            "accountID": "test-identifier-0001",
            "model": "computer-model",
            "name": "LoopSign",
        ]
        XCTAssertEqual(OPACK.encode(info), data("e7496163636f756e74494454746573742d6964656e7469666965722d3030303146616c7449524b80e9e82dc06a49796b566f540019b1c77b466274416464725131313a32323a33333a34343a35353a3636436d616376112233445566456d6f64656c4e636f6d70757465722d6d6f64656c446e616d65484c6f6f705369676e5b72656d6f746570616972696e675f73657269616c5f6e756d6265724c414141414141414141414141"))
    }

    func testDecodePeerInfo() throws {
        let decoded = try OPACK.decode(data("e346616c7449524b80000102030405060708090a0b0c0d0e0f456d6f64656c4a6950686f6e6531372c32446e616d654b5975616e206950686f6e65"))
        let dict = try XCTUnwrap(decoded as? [String: Any])
        XCTAssertEqual(dict["altIRK"] as? Data, data("000102030405060708090a0b0c0d0e0f"))
        XCTAssertEqual(dict["name"] as? String, "Yuan iPhone")
        XCTAssertEqual(dict["model"] as? String, "iPhone17,2")
    }

    func testDecodeBackReference() throws {
        let decoded = try OPACK.decode(data("e241614473616d654162a1"))
        let dict = try XCTUnwrap(decoded as? [String: Any])
        XCTAssertEqual(dict["a"] as? String, "same")
        XCTAssertEqual(dict["b"] as? String, "same")
    }

    func testRoundtripNested() throws {
        let value: [String: Any] = [
            "int": 42, "big": 70000, "bool": true, "str": "hello",
            "arr": [1, "two", Data([0xAA, 0xBB])],
            "dict": ["nested": "value"],
        ]
        let decoded = try OPACK.decode(OPACK.encode(value))
        let dict = try XCTUnwrap(decoded as? [String: Any])
        XCTAssertEqual(dict["int"] as? Int, 42)
        XCTAssertEqual(dict["big"] as? Int, 70000)
        XCTAssertEqual(dict["bool"] as? Bool, true)
        XCTAssertEqual(dict["str"] as? String, "hello")
        let arr = try XCTUnwrap(dict["arr"] as? [Any])
        XCTAssertEqual(arr.count, 3)
        XCTAssertEqual(arr[2] as? Data, Data([0xAA, 0xBB]))
        XCTAssertEqual((dict["dict"] as? [String: Any])?["nested"] as? String, "value")
    }
}
