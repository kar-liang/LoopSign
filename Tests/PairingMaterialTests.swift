import XCTest
import CryptoKit
@testable import LoopSign

final class PairingMaterialTests: XCTestCase {
    private func validPlist() -> [String: Any] {
        let key = Curve25519.Signing.PrivateKey()
        return [
            "private_key": key.rawRepresentation,
            "public_key": key.publicKey.rawRepresentation,
            "identifier": "test-identifier-0001"
        ]
    }

    func testValidMaterial() throws {
        let material = try RpPairingMaterial.parse(plist: validPlist())
        XCTAssertEqual(material.identifier, "test-identifier-0001")
        XCTAssertEqual(material.privateKey.count, 32)
        XCTAssertNil(material.altIRK)
    }

    func testAliasKeysNormalized() throws {
        var plist = validPlist()
        plist["e_private_key"] = plist.removeValue(forKey: "private_key")
        plist["e_public_key"] = plist.removeValue(forKey: "public_key")
        let material = try RpPairingMaterial.parse(plist: plist)
        XCTAssertEqual(material.identifier, "test-identifier-0001")
    }

    func testMissingPrivateKeyRejected() {
        let plist: [String: Any] = ["host_public_key": Data(repeating: 1, count: 32), "udid": "00008140-TEST"]
        XCTAssertThrowsError(try RpPairingMaterial.parse(plist: plist)) { error in
            XCTAssertEqual(error as? RpPairingMaterial.MaterialError, .missingField("private_key"))
        }
    }

    func testWrongLengthRejected() {
        var plist = validPlist()
        plist["private_key"] = Data(repeating: 1, count: 31)
        XCTAssertThrowsError(try RpPairingMaterial.parse(plist: plist)) { error in
            XCTAssertEqual(error as? RpPairingMaterial.MaterialError, .invalidLength(field: "private_key", actual: 31, expected: 32))
        }
    }

    func testPublicKeyMismatchRejected() {
        var plist = validPlist()
        plist["public_key"] = Curve25519.Signing.PrivateKey().publicKey.rawRepresentation
        XCTAssertThrowsError(try RpPairingMaterial.parse(plist: plist)) { error in
            XCTAssertEqual(error as? RpPairingMaterial.MaterialError, .publicKeyMismatch)
        }
    }

    func testEmptyIdentifierRejected() {
        var plist = validPlist()
        plist["identifier"] = ""
        XCTAssertThrowsError(try RpPairingMaterial.parse(plist: plist)) { error in
            XCTAssertEqual(error as? RpPairingMaterial.MaterialError, .emptyIdentifier)
        }
    }

    func testAltIRKKeptWhenValid() throws {
        var plist = validPlist()
        plist["alt_irk"] = Data(repeating: 7, count: 16)
        let material = try RpPairingMaterial.parse(plist: plist)
        XCTAssertEqual(material.altIRK?.count, 16)
    }

    func testParseFromPlistData() throws {
        let data = try PropertyListSerialization.data(fromPropertyList: validPlist(), format: .binary, options: 0)
        let material = try RpPairingMaterial.parse(data)
        XCTAssertEqual(material.identifier, "test-identifier-0001")
        XCTAssertThrowsError(try RpPairingMaterial.parse(Data("not a plist".utf8))) { error in
            XCTAssertEqual(error as? RpPairingMaterial.MaterialError, .notPlist)
        }
    }

    func testSignVerifies() throws {
        let material = try RpPairingMaterial.parse(plist: validPlist())
        let message = Data("hello".utf8)
        let signature = try material.sign(message)
        let pub = try Curve25519.Signing.PublicKey(rawRepresentation: material.publicKey)
        XCTAssertTrue(pub.isValidSignature(signature, for: message))
    }
}
