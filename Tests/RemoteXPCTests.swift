import XCTest
@testable import LoopSign

final class RemoteXPCTests: XCTestCase {

    func testObjectRoundTrip() throws {
        let object: RemoteXPC.Object = .dictionary([
            ("MessageType", .string("Handshake")),
            ("MessagingProtocolVersion", .uint64(7)),
            ("UUID", .uuid(UUID(uuidString: "E88F5028-B485-359C-BFDF-B372DE0E3A42")!)),
            ("Properties", .dictionary([
                ("RemoteXPCVersionFlags", .uint64(0x0100_0000_0000_0006)),
                ("SensitivePropertiesVisible", .bool(true)),
            ])),
            ("Services", .dictionary([])),
            ("Negative", .int64(-42)),
            ("Blob", .data(Data([1, 2, 3, 4, 5]))),
            ("List", .array([.string("a"), .uint64(9)])),
        ])
        let encoded = RemoteXPC.encodeObject(object)
        let decoded = try RemoteXPC.decodeObject(encoded)
        XCTAssertEqual(decoded, object)
    }

    func testMessageWrapper() throws {
        let encoded = RemoteXPC.encodeMessage(flags: 0x101, object: .dictionary([("A", .uint64(1))]), messageId: 1)
        let (msg, consumed) = try XCTUnwrap(try RemoteXPC.decodeMessage(encoded))
        XCTAssertEqual(consumed, encoded.count)
        XCTAssertEqual(msg.flags, 0x101)
        XCTAssertEqual(msg.object?.value(forKey: "A")?.asInt, 1)
        XCTAssertNil(try RemoteXPC.decodeMessage(Data(encoded.prefix(10))))
    }

    func testAFCPacketCodec() throws {
        let bytes = AFC.encodePacket(operation: .makeDir, packetNum: 3, headerPayload: Data("PublicStaging".utf8), payload: Data())
        let (entire, headerPayloadLen, op) = try AFC.decodeHeader(bytes)
        XCTAssertEqual(entire, UInt64(bytes.count))
        XCTAssertEqual(headerPayloadLen, UInt64(40 + 13))
        XCTAssertEqual(op, AFC.Opcode.makeDir.rawValue)
    }

    func testMessageOversizedBodyRejected() throws {
        var header = Data()
        header.appendLE(UInt32(0x29b00b92))
        header.appendLE(UInt32(0x101))
        header.appendLE(UInt64.max) // 损坏的 bodyLen 不能让 Int 转换陷阱
        header.appendLE(UInt64(1))
        XCTAssertThrowsError(try RemoteXPC.decodeMessage(header))
    }

    func testCheckinEnableSSLRejected() async throws {
        let pair = FakeStreamPair()
        let serverTask = Task {
            _ = try await RSDServiceConnection.readPlist(over: pair.server)
            try await RSDServiceConnection.sendPlist(["Request": "RSDCheckin"], over: pair.server)
            try await RSDServiceConnection.sendPlist(["Request": "StartService", "EnableSSL": true], over: pair.server)
        }
        do {
            try await RSDServiceConnection.checkin(over: pair.client)
            XCTFail("EnableSSL=true 时 checkin 应明确失败")
        } catch let error as RemoteXPC.XPCError {
            guard case .checkinFailed = error else { throw error }
        }
        serverTask.cancel()
    }

    func testUUIDObjectAsString() {
        let uuid = UUID(uuidString: "00008150-001E-2C3D-4E5F-6A7B8C9D0E1F")!
        XCTAssertEqual(RemoteXPC.Object.uuid(uuid).asString, "00008150-001E-2C3D-4E5F-6A7B8C9D0E1F")
    }

    func testLockdownGetUDID() async throws {
        let pair = FakeStreamPair()
        let serverTask = Task {
            let query = try await RSDServiceConnection.readPlist(over: pair.server)
            XCTAssertEqual(query["Request"] as? String, "QueryType")
            try await RSDServiceConnection.sendPlist(["Type": "com.apple.mobile.lockdown"], over: pair.server)
            let get = try await RSDServiceConnection.readPlist(over: pair.server)
            XCTAssertEqual(get["Request"] as? String, "GetValue")
            XCTAssertEqual(get["Key"] as? String, "UniqueDeviceID")
            try await RSDServiceConnection.sendPlist(["Value": "00008150-001E2C3D4E5F6A7B"], over: pair.server)
        }
        let udid = try await LockdownClient.deviceUDID(over: pair.client)
        serverTask.cancel()
        XCTAssertEqual(udid, "00008150-001E2C3D4E5F6A7B")
    }

    func testUDIDValidation() {
        // 现代 UDID（8-16）与旧式 40 位十六进制有效。
        XCTAssertTrue(PairingStore.isValidUDID("00008140-001C5CC23668801C"))
        XCTAssertTrue(PairingStore.isValidUDID("00008150001E2C3D4E5F6A7B8C9D0E1F2A3B4C5D"))
        // RSD 握手 UUID（8-4-4-4-12）不是 UDID：2026-12-18 真机证伪 C-10，
        // 握手 UUID 9A259B67-… 与真 UDID 00008140-… 无关，误记会毒化注册设备。
        XCTAssertFalse(PairingStore.isValidUDID("9A259B67-91D6-4BD2-B833-54299CF998CE"))
        XCTAssertFalse(PairingStore.isValidUDID(""))
        XCTAssertFalse(PairingStore.isValidUDID("00008140-001C5CC23668801"))
        XCTAssertFalse(PairingStore.isValidUDID("ZZZZZZZZ-001C5CC23668801C"))
    }

    // Fake RSD server: speaks HTTP/2 + XPC enough for the handshake.
    func testRSDHandshakeAgainstFakeServer() async throws {
        let pair = FakeStreamPair()
        let serverTask = Task {
            try await Self.runFakeRSDServer(stream: pair.server)
        }
        let handshake = try await RSDHandshake.perform(stream: pair.client)
        serverTask.cancel()
        XCTAssertEqual(handshake.protocolVersion, 7)
        XCTAssertEqual(handshake.services["com.apple.afc.shim.remote"]?.port, 12345)
        XCTAssertEqual(handshake.services["com.apple.mobile.installation_proxy.shim.remote"]?.port, 12346)
    }

    private static func runFakeRSDServer(stream: ByteStream) async throws {
        // Read client preface (24 bytes) + frames until the 0x201 root message
        // arrives (idevice order: empty dict, then 0x201, then stream 3 init).
        _ = try await stream.readExact(24)
        // Send our SETTINGS (MaxConcurrentStreams=100).
        try await stream.write(Data([0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 100]))
        var rootBuffer = Data()
        var sawInitFlags = false
        while !sawInitFlags {
            let header = try await stream.readExact(9)
            let b = header.startIndex
            let len = Int(header[b]) << 16 | Int(header[b + 1]) << 8 | Int(header[b + 2])
            let type = header[b + 3]
            let sid = UInt32(header[b + 8])
            let payload = try await stream.readExact(len)
            if type == 0x00, sid == 1 {
                rootBuffer.append(payload)
                while let (msg, consumed) = try RemoteXPC.decodeMessage(rootBuffer) {
                    rootBuffer.removeFirst(consumed)
                    rootBuffer = Data(rootBuffer)
                    if msg.flags == 0x201 {
                        sawInitFlags = true
                    }
                }
            }
        }
        let root: RemoteXPC.Object = .dictionary([
            ("MessagingProtocolVersion", .uint64(7)),
            ("UUID", .string("DEVICE-UUID")),
            ("Services", .dictionary([
                ("com.apple.afc.shim.remote", .dictionary([
                    ("Entitlement", .string("com.apple.afc")),
                    ("Port", .string("12345")),
                    ("Properties", .dictionary([("UsesRemoteXPC", .bool(false))])),
                ])),
                ("com.apple.mobile.installation_proxy.shim.remote", .dictionary([
                    ("Entitlement", .string("com.apple.mobile.installation_proxy")),
                    ("Port", .string("12346")),
                    ("Properties", .dictionary([("UsesRemoteXPC", .bool(false))])),
                ])),
            ])),
        ])
        let msg = RemoteXPC.encodeMessage(flags: 0x101, object: root, messageId: 1)
        func dataFrame(_ payload: Data) -> Data {
            var frame = Data()
            frame.append(UInt8((payload.count >> 16) & 0xFF)); frame.append(UInt8((payload.count >> 8) & 0xFF)); frame.append(UInt8(payload.count & 0xFF))
            frame.append(0x00); frame.append(0x00)
            frame.append(contentsOf: [0, 0, 0, 1])
            frame.append(payload)
            return frame
        }
        // Split across two DATA frames to exercise client-side reassembly.
        let split = msg.count / 2
        try await stream.write(dataFrame(Data(msg.prefix(split))))
        try await stream.write(dataFrame(Data(msg.dropFirst(split))))
    }
}

final class FakeStreamPair {
    let client: FakeEnd
    let server: FakeEnd

    init() {
        let c = FakeEnd()
        let s = FakeEnd()
        c.peer = s
        s.peer = c
        client = c
        server = s
    }
}

final class FakeEnd: ByteStream, @unchecked Sendable {
    weak var peer: FakeEnd?
    private var buffer = Data()
    private var waiters: [CheckedContinuation<Void, Never>] = []
    private let lock = NSLock()

    func write(_ data: Data) async throws {
        peer?.deliver(data)
    }

    private func deliver(_ data: Data) {
        lock.lock()
        buffer.append(data)
        let pending = waiters
        waiters = []
        lock.unlock()
        pending.forEach { $0.resume() }
    }

    func readSome(max: Int) async throws -> Data {
        while true {
            lock.lock()
            if !buffer.isEmpty {
                let out = Data(buffer.prefix(max))
                buffer.removeFirst(out.count)
                buffer = Data(buffer)
                lock.unlock()
                return out
            }
            lock.unlock()
            // 查缓冲与登记等待者必须原子：deliver 若在两者之间到达，
            // 等待者永远等不到唤醒（2026-12-18 CI 间歇 AFC 超时）。
            await withCheckedContinuation { cont in
                lock.lock()
                if buffer.isEmpty {
                    waiters.append(cont)
                    lock.unlock()
                } else {
                    lock.unlock()
                    cont.resume()
                }
            }
        }
    }

    func readExact(_ count: Int) async throws -> Data {
        var out = Data()
        while out.count < count {
            let chunk = try await readSome(max: count - out.count)
            out.append(chunk)
        }
        return out
    }

    func close() {}
}
