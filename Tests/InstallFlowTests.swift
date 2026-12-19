import XCTest
@testable import LoopSign

/// M2f 安装流水线测试：假 AFC 服务器 + 假 installation_proxy 驱动 InstallFlow 全程，
/// 覆盖新装、已装应用直接 Install、MissingPackagePath 重传重试、安装失败清理暂存四条路径。
final class InstallFlowTests: XCTestCase {

    private func makeIPAFile(bytes: Int = 1_500_000) throws -> (url: URL, data: Data) {
        var data = Data(count: bytes)
        for i in 0..<bytes { data[i] = UInt8(i % 251) }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("loopsign-flow-test-\(UUID().uuidString).ipa")
        try data.write(to: url)
        return (url, data)
    }

    private final class ProgressBox: @unchecked Sendable {
        private let lock = NSLock()
        private(set) var texts: [String] = []
        func append(_ text: String) { lock.lock(); texts.append(text); lock.unlock() }
    }

    private struct Rig {
        let flow: InstallFlow
        let afc: FakeAFCServer
        let inst: FakeInstProxyServer
        let progress = ProgressBox()
    }

    private func makeRig(installed: Bool, failFirstInstallMissingPath: Bool = false, installError: String? = nil, teamMismatchUntilUninstall: Bool = false) -> Rig {
        let afcPair = FakeStreamPair()
        let instPair = FakeStreamPair()
        let afc = FakeAFCServer(stream: afcPair.server)
        let inst = FakeInstProxyServer(stream: instPair.server, installed: installed, failFirstInstallMissingPath: failFirstInstallMissingPath, installError: installError, teamMismatchUntilUninstall: teamMismatchUntilUninstall)
        Task { await afc.run() }
        Task { await inst.run() }
        return Rig(flow: InstallFlow(afcStream: afcPair.client, installationProxyStream: instPair.client), afc: afc, inst: inst)
    }

    func testFreshInstallUploadsAndCleansUp() async throws {
        let (url, data) = try makeIPAFile()
        defer { try? FileManager.default.removeItem(at: url) }
        let rig = makeRig(installed: false)
        let progress = rig.progress
        try await rig.flow.run(ipaURL: url, bundleID: "com.example.app") { progress.append($0) }

        XCTAssertEqual(rig.afc.receivedData, data, "AFC 收到的字节应与 IPA 文件一致（流式分块重组）")
        XCTAssertEqual(rig.inst.commands, ["Install"], "未装应用应走 Install")
        XCTAssertEqual(rig.afc.removedPaths.count, 1, "安装后应清理暂存文件")
        XCTAssertTrue(rig.afc.removedPaths[0].hasPrefix("PublicStaging/com.example.app-"))
        XCTAssertTrue(rig.afc.removedPaths[0].hasSuffix(".ipa"))
        XCTAssertTrue(rig.progress.texts.contains { $0.hasPrefix("上传安装包") })
        XCTAssertTrue(rig.progress.texts.contains { $0.hasPrefix("安装中") })
    }

    func testInstalledAppStillUsesInstall() async throws {
        let (url, _) = try makeIPAFile(bytes: 4096)
        defer { try? FileManager.default.removeItem(at: url) }
        let rig = makeRig(installed: true)
        let progress = rig.progress
        try await rig.flow.run(ipaURL: url, bundleID: "com.example.app") { progress.append($0) }
        XCTAssertEqual(rig.inst.commands, ["Install"], "已装应用也直接 Install（Upgrade 对异签名旧包必被拒）")
    }

    func testMissingPackagePathReuploadsAndRetries() async throws {
        let (url, data) = try makeIPAFile(bytes: 4096)
        defer { try? FileManager.default.removeItem(at: url) }
        let rig = makeRig(installed: true, failFirstInstallMissingPath: true)
        let progress = rig.progress
        try await rig.flow.run(ipaURL: url, bundleID: "com.example.app") { progress.append($0) }
        XCTAssertEqual(rig.inst.commands, ["Install", "Install"], "MissingPackagePath 应重传后重试 Install")
        XCTAssertEqual(rig.afc.uploadCount, 2, "应重新上传一次暂存包")
        XCTAssertEqual(rig.afc.receivedData, data)
    }

    func testInstallFailureStillCleansUpAndMarksSent() async throws {
        let (url, _) = try makeIPAFile(bytes: 4096)
        defer { try? FileManager.default.removeItem(at: url) }
        let rig = makeRig(installed: false, installError: "fake installd refusal")
        do {
            let progress = rig.progress
        try await rig.flow.run(ipaURL: url, bundleID: "com.example.app") { progress.append($0) }
            XCTFail("安装被拒应抛错")
        } catch let flowError as InstallFlow.FlowError {
            XCTAssertTrue(flowError.installSent, "安装命令已发出时不应触发会话重建重试")
            guard case RemoteXPC.XPCError.installFailed = flowError.underlying else {
                return XCTFail("应透传 installFailed，实际 \(flowError.underlying)")
            }
        }
        XCTAssertEqual(rig.afc.removedPaths.count, 1, "安装失败也应清理暂存文件")
    }

    func testTeamMismatchWithoutReplaceThrowsAndDoesNotUninstall() async throws {
        let (url, _) = try makeIPAFile(bytes: 4096)
        defer { try? FileManager.default.removeItem(at: url) }
        let rig = makeRig(installed: true, teamMismatchUntilUninstall: true)
        let progress = rig.progress
        do {
            try await rig.flow.run(ipaURL: url, bundleID: "com.example.app") { progress.append($0) }
            XCTFail("异签名旧包未确认替换时应抛错")
        } catch let flowError as InstallFlow.FlowError {
            guard case RemoteXPC.XPCError.installFailed(let detail) = flowError.underlying else {
                return XCTFail("应透传 installFailed，实际 \(flowError.underlying)")
            }
            XCTAssertTrue(InstallationProxyClient.isTeamMismatch(detail), "错误应带异签名标记供界面弹确认")
        }
        XCTAssertEqual(rig.inst.commands, ["Install"], "未确认替换时不得卸载旧包")
    }

    func testTeamMismatchWithReplaceUninstallsAndReinstalls() async throws {
        let (url, data) = try makeIPAFile(bytes: 4096)
        defer { try? FileManager.default.removeItem(at: url) }
        let rig = makeRig(installed: true, teamMismatchUntilUninstall: true)
        let progress = rig.progress
        try await rig.flow.run(ipaURL: url, bundleID: "com.example.app", replaceDifferentTeam: true) { progress.append($0) }
        XCTAssertEqual(rig.inst.commands, ["Install", "Uninstall", "Install"], "确认替换后应卸载旧包、重传再装")
        XCTAssertEqual(rig.afc.uploadCount, 2, "卸载后应重新上传暂存包")
        XCTAssertEqual(rig.afc.receivedData, data)
    }

    func testErrorClassification() {
        XCTAssertTrue(IdeviceInstaller.isTransportError(ByteStreamError.closed))
        XCTAssertTrue(IdeviceInstaller.isTransportError(RemoteXPC.XPCError.connectionClosed))
        XCTAssertFalse(IdeviceInstaller.isTransportError(RemoteXPC.XPCError.installFailed("x")))
        XCTAssertFalse(IdeviceInstaller.isTransportError(AFC.AFCError.status(8)))

        guard case .rejected(_) = IdeviceInstaller.mapError(RemoteXPC.XPCError.installFailed("denied")) else {
            return XCTFail("installFailed 应映射为 rejected")
        }
        guard case .pairingUnsupported(_) = IdeviceInstaller.mapError(RPPairingClient.ClientError.pairVerifyFailed("bad key")) else {
            return XCTFail("pairVerifyFailed 应映射为 pairingUnsupported")
        }
        guard case .transport(_) = IdeviceInstaller.mapError(ByteStreamError.timeout) else {
            return XCTFail("字节流超时应映射为 transport")
        }
    }
}

// MARK: - 假 AFC 服务器

final class FakeAFCServer: @unchecked Sendable {
    private let stream: ByteStream
    private let lock = NSLock()
    private var _received = Data()
    private var _removed: [String] = []
    private var _uploadCount = 0
    private var packetNum: UInt64 = 0

    var receivedData: Data { lock.lock(); defer { lock.unlock() }; return _received }
    var removedPaths: [String] { lock.lock(); defer { lock.unlock() }; return _removed }
    var uploadCount: Int { lock.lock(); defer { lock.unlock() }; return _uploadCount }

    init(stream: ByteStream) { self.stream = stream }

    func run() async {
        do {
            try await handleCheckin()
            while true {
                let header = try await stream.readExact(AFC.headerLen)
                let (entireLen, headerPayloadLen, operation) = try AFC.decodeHeader(header)
                let headerPayload = try await stream.readExact(Int(headerPayloadLen) - AFC.headerLen)
                let payload = entireLen > headerPayloadLen ? try await stream.readExact(Int(entireLen - headerPayloadLen)) : Data()
                try await respond(operation: operation, headerPayload: headerPayload, payload: payload)
            }
        } catch {
            // 测试结束时流被弃置，静默退出。
        }
    }

    private func handleCheckin() async throws {
        _ = try await RSDServiceConnection.readPlist(over: stream)
        try await RSDServiceConnection.sendPlist(["Request": "RSDCheckin"], over: stream)
        try await RSDServiceConnection.sendPlist(["Request": "StartService"], over: stream)
    }

    private func respond(operation: UInt64, headerPayload: Data, payload: Data) async throws {
        switch AFC.Opcode(rawValue: operation) {
        case .getFileInfo:
            try await sendStatus(8) // ObjectNotFound → 客户端走 MakeDir
        case .makeDir, .fileClose:
            try await sendStatus(0)
        case .fileOpen:
            lock.lock(); _uploadCount += 1; _received = Data(); lock.unlock()
            var fd = Data(); fd.appendLE(UInt64(42))
            try await send(op: .fileOpenRes, headerPayload: fd, payload: Data())
        case .write:
            lock.lock(); _received.append(payload); lock.unlock()
            try await sendStatus(0)
        case .removePath:
            lock.lock(); _removed.append(String(decoding: headerPayload, as: UTF8.self)); lock.unlock()
            try await sendStatus(0)
        default:
            try await sendStatus(0)
        }
    }

    private func sendStatus(_ code: UInt64) async throws {
        var payload = Data(); payload.appendLE(code)
        try await send(op: .status, headerPayload: payload, payload: Data())
    }

    private func send(op: AFC.Opcode, headerPayload: Data, payload: Data) async throws {
        let bytes = AFC.encodePacket(operation: op, packetNum: packetNum, headerPayload: headerPayload, payload: payload)
        packetNum += 1
        try await stream.write(bytes)
    }
}

// MARK: - 假 installation_proxy 服务器

final class FakeInstProxyServer: @unchecked Sendable {
    private let stream: ByteStream
    private let lock = NSLock()
    private var installed: Bool
    private let failFirstInstallMissingPath: Bool
    private let installError: String?
    private let teamMismatchUntilUninstall: Bool
    private var installAttempts = 0
    private var _commands: [String] = []

    var commands: [String] { lock.lock(); defer { lock.unlock() }; return _commands }

    init(stream: ByteStream, installed: Bool, failFirstInstallMissingPath: Bool, installError: String?, teamMismatchUntilUninstall: Bool = false) {
        self.stream = stream
        self.installed = installed
        self.failFirstInstallMissingPath = failFirstInstallMissingPath
        self.installError = installError
        self.teamMismatchUntilUninstall = teamMismatchUntilUninstall
    }

    func run() async {
        do {
            _ = try await RSDServiceConnection.readPlist(over: stream)
            try await RSDServiceConnection.sendPlist(["Request": "RSDCheckin"], over: stream)
            try await RSDServiceConnection.sendPlist(["Request": "StartService"], over: stream)
            while true {
                let request = try await RSDServiceConnection.readPlist(over: stream)
                try await handle(request)
            }
        } catch {
            // 测试结束时流被弃置，静默退出。
        }
    }

    private func handle(_ request: [String: Any]) async throws {
        switch request["Command"] as? String {
        case "Lookup":
            lock.lock(); let isInstalled = installed; lock.unlock()
            let result: [String: Any] = isInstalled ? ["com.example.app": ["CFBundleIdentifier": "com.example.app"]] : [:]
            try await RSDServiceConnection.sendPlist(["LookupResult": result], over: stream)
        case "Uninstall":
            lock.lock(); _commands.append("Uninstall"); installed = false; lock.unlock()
            try await RSDServiceConnection.sendPlist(["PercentComplete": 100, "Status": "Complete"], over: stream)
        case "Install", "Upgrade":
            let command = request["Command"] as? String ?? ""
            lock.lock(); _commands.append(command); lock.unlock()
            lock.lock(); installAttempts += 1; let attempt = installAttempts; let isInstalled = installed; lock.unlock()
            if teamMismatchUntilUninstall, isInstalled {
                try await RSDServiceConnection.sendPlist(["Error": "MismatchedApplicationIdentifierEntitlement", "ErrorDescription": "Upgrade's application-identifier entitlement string (AAAAA11111.com.example.app) does not match installed application's application-identifier string (BBBBB22222.com.example.app); rejecting upgrade."], over: stream)
                return
            }
            if failFirstInstallMissingPath, attempt == 1 {
                try await RSDServiceConnection.sendPlist(["Error": "MissingPackagePath"], over: stream)
                return
            }
            if let installError {
                try await RSDServiceConnection.sendPlist(["ErrorDescription": installError], over: stream)
                return
            }
            try await RSDServiceConnection.sendPlist(["PercentComplete": 50], over: stream)
            lock.lock(); installed = true; lock.unlock()
            try await RSDServiceConnection.sendPlist(["PercentComplete": 100, "Status": "Complete"], over: stream)
        default:
            try await RSDServiceConnection.sendPlist(["ErrorDescription": "unknown command (fake)"], over: stream)
        }
    }
}
