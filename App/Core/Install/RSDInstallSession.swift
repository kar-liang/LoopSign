import Foundation

/// 一次完整的 RSD 安装会话（M2f）：把 M2b–M2e 已真机验证的链路收拢成一个对象——
/// RPPairing 控制通道 → pair-verify → createListener → TLS-PSK → CDTunnel →
/// 用户态 TCP → RSD 服务发现。之后按服务名开连接（AFC / installation_proxy）。
///
/// 会话内只建一次隧道；close() 后整条链全部关闭。重建重试由 IdeviceInstaller
/// 在会话层做（失败且安装命令未发出时重建一次），本对象不做内部重试，
/// 只有 createListener 后连隧道端口带一次 C-8 就绪重试。
final class RSDInstallSession: @unchecked Sendable {

    static let afcServiceName = "com.apple.afc.shim.remote"
    static let installationProxyServiceName = "com.apple.mobile.installation_proxy.shim.remote"
    static let lockdownServiceName = "com.apple.mobile.lockdown.remote.trusted"

    let handshake: RSDHandshake

    private let control: RPPairingClient
    private let adapter: TunnelTCPAdapter
    private var closed = false

    private init(control: RPPairingClient, adapter: TunnelTCPAdapter, handshake: RSDHandshake) {
        self.control = control
        self.adapter = adapter
        self.handshake = handshake
    }

    /// 建立会话并完成 RSD 服务发现。任一步失败都关闭已建部分后抛错，
    /// 错误原样上抛（分类映射在 IdeviceInstaller）。
    static func connect(material: RpPairingMaterial,
                        prepareLoopback: @escaping () async -> Void = {}) async throws -> RSDInstallSession {
        let control = try await RPPairingClient.connect(prepareLoopback: prepareLoopback)
        var tls: TLSPSKStream?
        do {
            try await control.pairVerify(material: material)
            AppLog.info("install", "安装会话：pair-verify 成功")
            let listenerPort = try await control.createListener()
            AppLog.info("install", "安装会话：createListener 成功，隧道端口 \(listenerPort)")
            guard let psk = control.encryptionKey else {
                throw RPPairingClient.ClientError.badResponse("pair-verify 后缺少隧道 PSK")
            }
            let tlsStream = try await connectTunnel(port: listenerPort, psk: psk,
                                                    prepareLoopback: prepareLoopback)
            tls = tlsStream
            let info = try await CDTunnel.handshake(over: tlsStream)
            AppLog.info("install", "安装会话：CDTunnel 成功，本机 \(info.clientAddress)，服务端 \(info.serverAddress)，RSD 端口 \(info.serverRSDPort)，MTU \(info.mtu)")
            let localAddr = try UserspaceTCP.parseIPv6(info.clientAddress)
            let remoteAddr = try UserspaceTCP.parseIPv6(info.serverAddress)
            let adapter = TunnelTCPAdapter(stream: tlsStream, localAddress: localAddr, remoteAddress: remoteAddr, mtu: info.mtu)
            let rsdStream = try await adapter.connect(port: UInt16(clamping: info.serverRSDPort))
            let handshake = try await RSDHandshake.perform(stream: rsdStream)
            AppLog.info("install", "安装会话：RSD 服务发现成功，\(handshake.services.count) 个服务，设备 UUID \(handshake.uuid)")
            AppLog.info("install", "RSD 服务清单：\(handshake.services.keys.sorted().joined(separator: ", "))")
            return RSDInstallSession(control: control, adapter: adapter, handshake: handshake)
        } catch {
            tls?.close()
            control.close()
            throw error
        }
    }

    /// 隧道端口建连 + TLS-PSK 握手一体（0.4.2）：直连握手失败自动回退
    /// 回环重试一次（路线已定回环时直接走回环，不消耗一次性 listener）。
    /// C-8：createListener 返回后隧道监听可能尚未就绪，整体失败等 1s 再试一次；
    /// 仍失败由 IdeviceInstaller 重建会话（新 createListener）兜底。
    private static func connectTunnel(port: UInt16, psk: Data,
                                      prepareLoopback: @escaping () async -> Void) async throws -> TLSPSKStream {
        do {
            return try await DeviceTransport.connectWithHandshake(
                port: port, prepareLoopback: prepareLoopback) { stream in
                try await TLSPSKStream.handshake(over: stream, psk: psk)
            }
        } catch {
            AppLog.warn("install", "隧道端口首连失败（\(error.localizedDescription)），1s 后重试一次")
            try await Task.sleep(nanoseconds: 1_000_000_000)
            return try await DeviceTransport.connectWithHandshake(
                port: port, prepareLoopback: prepareLoopback) { stream in
                try await TLSPSKStream.handshake(over: stream, psk: psk)
            }
        }
    }

    /// 按服务名开一条新连接（未做 RSD checkin，checkin 由 InstallFlow 在用前完成，
    /// 这样假服务器测试能覆盖 checkin 顺序）。
    func serviceStream(named name: String) async throws -> ByteStream {
        guard let service = handshake.services[name] else {
            throw RemoteXPC.XPCError.serviceNotFound(name)
        }
        return try await adapter.connect(port: service.port)
    }

    /// 经 lockdown 服务读取设备 UDID（UniqueDeviceID）。
    func deviceUDID() async throws -> String {
        let stream = try await serviceStream(named: Self.lockdownServiceName)
        defer { stream.close() }
        try await RSDServiceConnection.checkin(over: stream)
        return try await LockdownClient.deviceUDID(over: stream)
    }

    func close() {
        guard !closed else { return }
        closed = true
        adapter.close()
        control.close()
    }
}

/// 安装流水线（M2f）：AFC 上传已签名 IPA → installation_proxy 安装/升级 →
/// 查询确认 → 清理暂存文件。与会话建立解耦，测试用假 AFC/假安装代理直接驱动。
struct InstallFlow {

    /// 流水线失败包装：installSent 表示安装命令是否已发给设备——
    /// 未发出时的传输类失败可安全重建会话重试，已发出则不重试（结果未知）。
    struct FlowError: Error {
        var underlying: Error
        var installSent: Bool
    }

    let afcStream: ByteStream
    let installationProxyStream: ByteStream

    /// replaceDifferentTeam：设备上已有其他签名方的同名应用被 installd 拒绝覆盖时，
    /// 是否先卸载旧包再装（旧包数据随卸载删除）。默认 false——只在用户于界面
    /// 明确确认后才传 true；后台续签永不自动替换。
    func run(ipaURL: URL, bundleID: String, replaceDifferentTeam: Bool = false, progress: @escaping @Sendable (String) -> Void) async throws {
        var installSent = false
        var stagedPath: String?
        // AFCClient 先建好（构造不发 IO），失败清理时复用同一实例，保持包序号连续。
        let afc = AFCClient(stream: afcStream)
        let instProxy = InstallationProxyClient(stream: installationProxyStream)
        do {
            try await RSDServiceConnection.checkin(over: afcStream)
            try await RSDServiceConnection.checkin(over: installationProxyStream)

            try await afc.ensurePublicStaging()
            let path = "PublicStaging/\(bundleID)-\(UUID().uuidString).ipa"
            stagedPath = path
            progress("上传安装包 0%")
            try await afc.upload(fileURL: ipaURL, to: path) { fraction in
                progress("上传安装包 \(Int((fraction * 100).rounded()))%")
            }
            AppLog.info("install", "IPA 已上传到 \(path)")

            let existing = try await instProxy.lookup(bundleIds: [bundleID])
            let alreadyInstalled = existing[bundleID] != nil
            progress(alreadyInstalled ? "升级安装中 0%" : "安装中 0%")
            installSent = true
            // 直接用 Install（与 idevice/AltStore 一致）：Upgrade 要求新旧
            // application-identifier 一致，旧包由其他签名方装时必被拒
            //（0.1.34 真机：MismatchedApplicationIdentifierEntitlement），
            // 且失败的 Upgrade 会消费掉暂存包，随后 Install 报 MissingPackagePath。
            do {
                try await instProxy.install(packagePath: path, bundleId: bundleID, upgrade: false) { percent in
                    progress("安装中 \(percent)%")
                }
            } catch let error as RemoteXPC.XPCError {
                guard case .installFailed(let detail) = error else { throw error }
                if InstallationProxyClient.isTeamMismatch(detail) {
                    // 异签名旧包：Install 同样过不了 installd 的 application-identifier
                    // 校验。未获用户确认时原样抛错（界面据此弹「删除旧包并重装」确认）；
                    // 已确认则卸载旧包、重传暂存包再装。
                    guard replaceDifferentTeam else { throw error }
                    AppLog.warn("install", "异签名旧包已被用户确认替换（\(detail)），卸载旧包后重装")
                    progress("删除异签名旧包…")
                    try await instProxy.uninstall(bundleId: bundleID)
                    let retryPath = "PublicStaging/\(bundleID)-\(UUID().uuidString).ipa"
                    stagedPath = retryPath
                    try await afc.upload(fileURL: ipaURL, to: retryPath) { fraction in
                        progress("上传安装包 \(Int((fraction * 100).rounded()))%")
                    }
                    try await instProxy.install(packagePath: retryPath, bundleId: bundleID, upgrade: false) { percent in
                        progress("安装中 \(percent)%")
                    }
                } else if detail.contains("MissingPackagePath") {
                    AppLog.warn("install", "暂存包已被设备消费（\(detail)），重新上传后重试安装")
                    let retryPath = "PublicStaging/\(bundleID)-\(UUID().uuidString).ipa"
                    stagedPath = retryPath
                    try await afc.upload(fileURL: ipaURL, to: retryPath) { fraction in
                        progress("上传安装包 \(Int((fraction * 100).rounded()))%")
                    }
                    try await instProxy.install(packagePath: retryPath, bundleId: bundleID, upgrade: false) { percent in
                        progress("安装中 \(percent)%")
                    }
                } else {
                    throw error
                }
            }

            progress("安装完成，正在确认…")
            let after = try await instProxy.lookup(bundleIds: [bundleID])
            guard after[bundleID] != nil else {
                throw RemoteXPC.XPCError.installFailed("安装代理报告完成，但查询不到 \(bundleID)")
            }
            AppLog.info("install", "安装确认成功：\(bundleID)")
            await cleanup(afc: afc, path: stagedPath ?? path)
        } catch {
            if let stagedPath {
                await cleanup(afc: afc, path: stagedPath)
            }
            throw FlowError(underlying: error, installSent: installSent)
        }
    }

    /// 清理暂存 IPA：失败只记日志，不改变安装结果（PublicStaging 残留无害，
    /// 下次上传用新 uuid 名，不会撞名）。
    private func cleanup(afc: AFCClient, path: String) async {
        do {
            try await afc.remove(path: path)
        } catch {
            AppLog.warn("install", "暂存文件清理失败（\(path)）：\(error.localizedDescription)")
        }
    }
}
