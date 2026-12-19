import Foundation

// AFC + installation_proxy over RSD (M2e). Semantics follow idevice afc + installation_proxy.

enum AFC {

    enum AFCError: Error, CustomStringConvertible {
        case invalidMagic
        case status(UInt64)
        case malformed(String)

        var description: String {
            switch self {
            case .invalidMagic: return "AFC 包魔数错误"
            case .status(let code): return "AFC 返回错误码 \(code)"
            case .malformed(let m): return "AFC 格式错误：\(m)"
            }
        }
    }

    static let magic: UInt64 = 0x4141504c36414643
    static let headerLen = 40
    static let maxTransfer = 1024 * 1024

    enum Opcode: UInt64 {
        case status = 0x01
        case data = 0x02
        case readDir = 0x03
        case writeFile = 0x05
        case removePath = 0x08
        case makeDir = 0x09
        case getFileInfo = 0x0a
        case getDevInfo = 0x0b
        case fileOpen = 0x0d
        case fileOpenRes = 0x0e
        case write = 0x10
        case fileClose = 0x14
    }

    struct Packet {
        var operation: UInt64
        var headerPayload: Data
        var payload: Data
    }

    static func encodePacket(operation: Opcode, packetNum: UInt64, headerPayload: Data, payload: Data) -> Data {
        var out = Data()
        let headerLenTotal = UInt64(headerLen + headerPayload.count)
        out.appendLE(magic)
        out.appendLE(headerLenTotal + UInt64(payload.count))
        out.appendLE(headerLenTotal)
        out.appendLE(packetNum)
        out.appendLE(operation.rawValue)
        out.append(headerPayload)
        out.append(payload)
        return out
    }

    static func decodeHeader(_ data: Data) throws -> (entireLen: UInt64, headerPayloadLen: UInt64, operation: UInt64) {
        guard data.count >= headerLen else { throw AFCError.malformed("AFC 头过短") }
        let b = data.startIndex
        func le64(_ o: Int) -> UInt64 { (0..<8).reduce(UInt64(0)) { $0 | UInt64(data[b + o + $1]) << (8 * $1) } }
        guard le64(0) == magic else { throw AFCError.invalidMagic }
        return (le64(8), le64(16), le64(32))
    }
}

final class AFCClient: @unchecked Sendable {
    private let stream: ByteStream
    private var packetNum: UInt64 = 0

    init(stream: ByteStream) { self.stream = stream }

    private func sendOp(_ op: AFC.Opcode, headerPayload: Data, payload: Data = Data()) async throws -> AFC.Packet {
        let bytes = AFC.encodePacket(operation: op, packetNum: packetNum, headerPayload: headerPayload, payload: payload)
        packetNum += 1
        try await stream.write(bytes)
        return try await readPacket()
    }

    private func readPacket() async throws -> AFC.Packet {
        try await withStreamTimeout(30, stream: stream, label: "AFC 响应") {
            try await self.readPacketBody()
        }
    }

    private func readPacketBody() async throws -> AFC.Packet {
        let header = try await stream.readExact(AFC.headerLen)
        let (entireLen, headerPayloadLen, operation) = try AFC.decodeHeader(header)
        guard headerPayloadLen >= UInt64(AFC.headerLen), entireLen >= headerPayloadLen,
              entireLen <= 16 * 1024 * 1024 else {
            throw AFC.AFCError.malformed("AFC 长度字段异常（entire=\(entireLen)，headerPayload=\(headerPayloadLen)）")
        }
        let headerPayload = try await stream.readExact(Int(headerPayloadLen) - AFC.headerLen)
        let payload = entireLen > headerPayloadLen ? try await stream.readExact(Int(entireLen - headerPayloadLen)) : Data()
        let packet = AFC.Packet(operation: operation, headerPayload: headerPayload, payload: payload)
        if operation == AFC.Opcode.status.rawValue {
            guard headerPayload.count >= 8 else { throw AFC.AFCError.malformed("AFC 状态包过短") }
            let code = (0..<8).reduce(UInt64(0)) { $0 | UInt64(headerPayload[headerPayload.startIndex + $1]) << (8 * $1) }
            if code != 0 { throw AFC.AFCError.status(code) }
        }
        return packet
    }

    func listDir(_ path: String) async throws -> [String] {
        let res = try await sendOp(.readDir, headerPayload: Data(path.utf8))
        return res.payload.split(separator: 0).map { String(decoding: $0, as: UTF8.self) }.filter { !$0.isEmpty }
    }

    func makeDir(_ path: String) async throws {
        _ = try await sendOp(.makeDir, headerPayload: Data(path.utf8))
    }

    func fileExists(_ path: String) async -> Bool {
        (try? await sendOp(.getFileInfo, headerPayload: Data(path.utf8))) != nil
    }

    func ensurePublicStaging() async throws {
        if await !fileExists("PublicStaging") {
            do {
                try await makeDir("PublicStaging")
            } catch AFC.AFCError.status(16) {
                // ObjectExists：目录已存在（GetFileInfo 误报不存在时兜底），视为成功。
            }
        }
    }

    /// Removes a path inside the AFC jail (staged IPA cleanup after install).
    func remove(path: String) async throws {
        _ = try await sendOp(.removePath, headerPayload: Data(path.utf8))
    }

    /// Streams a file to a path inside the AFC jail without loading it whole
    /// into memory (signed IPAs can be hundreds of MB), reporting 0...1 progress.
    func upload(fileURL: URL, to path: String, progress: @escaping @Sendable (Double) -> Void) async throws {
        let handle = try FileHandle(forReadingFrom: fileURL)
        defer { try? handle.close() }
        var total: Int64 = 0
        if let attrs = try? FileManager.default.attributesOfItem(atPath: fileURL.path),
           let size = attrs[.size] as? NSNumber {
            total = size.int64Value
        }

        var openPayload = Data()
        openPayload.appendLE(UInt64(3)) // WrOnly: O_WRONLY|O_CREAT|O_TRUNC
        openPayload.append(Data(path.utf8))
        let res = try await sendOp(.fileOpen, headerPayload: openPayload)
        guard res.headerPayload.count >= 8 else { throw AFC.AFCError.malformed("FileOpen 响应过短") }
        let fd = (0..<8).reduce(UInt64(0)) { $0 | UInt64(res.headerPayload[res.headerPayload.startIndex + $1]) << (8 * $1) }
        var fdPayload = Data(); fdPayload.appendLE(fd)
        var sent: Int64 = 0
        while let chunk = try handle.read(upToCount: AFC.maxTransfer), !chunk.isEmpty {
            _ = try await sendOp(.write, headerPayload: fdPayload, payload: chunk)
            sent += Int64(chunk.count)
            progress(total > 0 ? Double(sent) / Double(total) : 1)
        }
        _ = try await sendOp(.fileClose, headerPayload: fdPayload)
        progress(1)
    }

    /// Uploads bytes to a path inside the AFC jail, reporting 0...1 progress.
    func upload(data: Data, to path: String, progress: @escaping @Sendable (Double) -> Void) async throws {
        var openPayload = Data()
        openPayload.appendLE(UInt64(3)) // WrOnly: O_WRONLY|O_CREAT|O_TRUNC
        openPayload.append(Data(path.utf8))
        let res = try await sendOp(.fileOpen, headerPayload: openPayload)
        guard res.headerPayload.count >= 8 else { throw AFC.AFCError.malformed("FileOpen 响应过短") }
        let fd = (0..<8).reduce(UInt64(0)) { $0 | UInt64(res.headerPayload[res.headerPayload.startIndex + $1]) << (8 * $1) }
        var fdPayload = Data(); fdPayload.appendLE(fd)
        var sent = 0
        while sent < data.count {
            let chunk = Data(data[(data.startIndex + sent)..<min(data.endIndex, data.startIndex + sent + AFC.maxTransfer)])
            _ = try await sendOp(.write, headerPayload: fdPayload, payload: chunk)
            sent += chunk.count
            progress(Double(sent) / Double(max(data.count, 1)))
        }
        _ = try await sendOp(.fileClose, headerPayload: fdPayload)
    }
}

final class InstallationProxyClient: @unchecked Sendable {
    private let stream: ByteStream

    init(stream: ByteStream) { self.stream = stream }

    /// instproxy 拒绝报文可能只带 Error 不带 ErrorDescription（2026-12-18 审计）：
    /// 两者任一存在即视为拒绝，文案拼齐原文，避免误报成进度超时。
    static func installErrorText(_ res: [String: Any]) -> String? {
        let code = res["Error"] as? String
        let detail = res["ErrorDescription"] as? String
        switch (code, detail) {
        case let (code?, detail?): return "\(code)：\(detail)"
        case let (code?, nil): return code
        case let (nil, detail?): return detail
        case (nil, nil): return nil
        }
    }

    /// 设备上已有其他签名方的同名应用时，installd 以此错误拒绝覆盖安装
    /// （application-identifier 前缀不一致；2026-12-19 真机：证书签漫画坞
    /// D93J85BEQB.app.rain8097.diamond3440 vs 备用 ID 5W8PMY6U2F.com.karliang.mangadock）。
    /// Install 与 Upgrade 同样受此校验，换命令绕不过，只能先卸载旧包再装。
    static func isTeamMismatch(_ detail: String) -> Bool {
        detail.contains("MismatchedApplicationIdentifierEntitlement")
    }

    /// 卸载已装应用（instproxy Uninstall）。破坏性操作：应用数据随卸载删除，
    /// 只允许在用户明确确认「替换异签名旧包」后调用。
    func uninstall(bundleId: String) async throws {
        try await RSDServiceConnection.sendPlist([
            "Command": "Uninstall",
            "ApplicationIdentifier": bundleId,
        ], over: stream)
        while true {
            let res = try await withStreamTimeout(120, stream: stream, label: "卸载进度") {
                try await RSDServiceConnection.readPlist(over: self.stream)
            }
            if let err = Self.installErrorText(res) {
                throw RemoteXPC.XPCError.installFailed(err)
            }
            if (res["Status"] as? String) == "Complete" { return }
        }
    }

    func lookup(bundleIds: [String]) async throws -> [String: Any] {
        try await RSDServiceConnection.sendPlist([
            "Command": "Lookup",
            "ClientOptions": ["ApplicationType": "Any", "BundleIDs": bundleIds],
        ], over: stream)
        let res = try await withStreamTimeout(30, stream: stream, label: "安装代理查询") {
            try await RSDServiceConnection.readPlist(over: self.stream)
        }
        if let err = Self.installErrorText(res) {
            throw RemoteXPC.XPCError.installFailed(err)
        }
        return (res["LookupResult"] as? [String: Any]) ?? [:]
    }

    /// Installs the package at an AFC-jail path, reporting percent complete.
    /// `upgrade` sends the Upgrade command for an already-installed bundle ID
    /// (renewal path); InstallFlow falls back to Install if Upgrade is rejected.
    func install(packagePath: String, bundleId: String, upgrade: Bool = false, progress: @escaping @Sendable (Int) -> Void) async throws {
        try await RSDServiceConnection.sendPlist([
            "Command": upgrade ? "Upgrade" : "Install",
            "ClientOptions": ["CFBundleIdentifier": bundleId, "PackageType": "Developer"],
            "PackagePath": packagePath,
        ], over: stream)
        while true {
            // 每条进度消息 120s 无进展上限：设备持续回报进度时不会误杀。
            let res = try await withStreamTimeout(120, stream: stream, label: "安装进度") {
                try await RSDServiceConnection.readPlist(over: self.stream)
            }
            if let err = Self.installErrorText(res) {
                throw RemoteXPC.XPCError.installFailed(err)
            }
            if let percent = res["PercentComplete"] as? NSNumber {
                progress(percent.intValue)
            }
            if (res["Status"] as? String) == "Complete" { return }
        }
    }
}
