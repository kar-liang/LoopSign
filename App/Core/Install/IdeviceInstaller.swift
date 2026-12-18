import Foundation
import Observation

/// 基于「本地回环隧道 + 远程配对（RSD）」的本机安装通道（M2f 接通）。
///
/// 前置条件：
/// 1. 回环隧道已连接（`LoopbackVPNManager.status == .connected`）；
/// 2. 已有本机配对生成的 RP 配对材料（`PairingStore.material`）。
///
/// 安装流程：RSDInstallSession 建隧道并发现服务 → AFC 流式上传已签名 IPA 到
/// PublicStaging → installation_proxy Install/Upgrade → 查询确认 → 清理暂存。
/// 安装命令发出前的传输类失败重建会话重试一次（5s 退避）；命令已发出后不重试，
/// 避免结果未知时重复安装。
@MainActor
final class IdeviceInstaller: InstallService {

    private let vpn: LoopbackVPNManager
    private let pairing: PairingStore

    init(vpn: LoopbackVPNManager, pairing: PairingStore) {
        self.vpn = vpn
        self.pairing = pairing
    }

    func install(ipaURL: URL, bundleID: String, progress: @escaping @MainActor (String) -> Void) async throws {
        guard vpn.status == .connected else { throw InstallError.loopbackNotConnected }
        guard let material = pairing.material else {
            if pairing.info?.kind == .legacy {
                throw InstallError.pairingUnsupported("当前是旧版 lockdown 配对文件，隧道安装需要本机配对生成的远程配对材料，请先在设置页完成「本机配对」。")
            }
            throw InstallError.pairingMissing
        }

        var attempt = 0
        while true {
            attempt += 1
            do {
                progress("建立安装隧道…")
                let session = try await RSDInstallSession.connect(material: material)
                defer { session.close() }
                let afcStream = try await session.serviceStream(named: RSDInstallSession.afcServiceName)
                let instStream = try await session.serviceStream(named: RSDInstallSession.installationProxyServiceName)
                let flow = InstallFlow(afcStream: afcStream, installationProxyStream: instStream)
                try await flow.run(ipaURL: ipaURL, bundleID: bundleID) { text in
                    Task { @MainActor in progress(text) }
                }
                return
            } catch let flowError as InstallFlow.FlowError {
                let mapped = Self.mapError(flowError.underlying)
                if attempt == 1, !flowError.installSent, Self.isTransportError(flowError.underlying) {
                    AppLog.warn("install", "安装会话传输失败（\(flowError.underlying.localizedDescription)），5s 后重建会话重试一次")
                    progress("连接中断，正在重建会话重试…")
                    try? await Task.sleep(nanoseconds: 5_000_000_000)
                    continue
                }
                AppLog.error("install", "安装失败：\(mapped.localizedDescription)")
                throw mapped
            } catch {
                let mapped = Self.mapError(error)
                if attempt == 1, Self.isTransportError(error) {
                    AppLog.warn("install", "安装会话建立失败（\(error.localizedDescription)），5s 后重建会话重试一次")
                    progress("连接中断，正在重建会话重试…")
                    try? await Task.sleep(nanoseconds: 5_000_000_000)
                    continue
                }
                AppLog.error("install", "安装失败：\(mapped.localizedDescription)")
                throw mapped
            }
        }
    }

    /// 设备 UDID：配对文件里有就直接用；本机配对材料不含 udid 时，
    /// 开一次 RSD 会话从握手 UUID 学到并写回配对文件（之后不再开会话）。
    /// 签名准备（注册设备）依赖它，M2f 前这条路会因 udid 为空直接失败。
    func deviceUDID() async throws -> String {
        if let udid = pairing.info?.udid, !udid.isEmpty { return udid }
        guard vpn.status == .connected else { throw InstallError.loopbackNotConnected }
        guard let material = pairing.material else { throw InstallError.pairingMissing }
        do {
            let session = try await RSDInstallSession.connect(material: material)
            defer { session.close() }
            // UDID 以 lockdown UniqueDeviceID 为准；RSD 握手 UUID 只是隧道
            // 身份标识。lockdown 读取失败时退回握手 UUID 并归一化为 UDID 形式，
            // 两条路径都把原始值打进日志，注册设备结果可直接验证。
            do {
                let udid = try await session.deviceUDID()
                AppLog.info("install", "lockdown 读取 UDID 成功：\(udid)（握手 UUID \(session.handshake.uuid)）")
                pairing.recordDeviceUDID(udid)
                return udid
            } catch {
                AppLog.warn("install", "lockdown 读取 UDID 失败（\(error.localizedDescription)），退回握手 UUID")
                let uuid = session.handshake.uuid
                guard !uuid.isEmpty else {
                    throw InstallError.protocolError("RSD 握手未返回设备 UUID")
                }
                let udid = Self.normalizeUDID(uuid)
                AppLog.info("install", "握手 UUID 归一化 UDID：\(udid)（原始 \(uuid)）")
                pairing.recordDeviceUDID(udid)
                return udid
            }
        } catch {
            throw Self.mapError(error)
        }
    }

    /// UUID 形式（8-4-4-4-12）转现代 UDID 形式（8-16）：去连字符取前 24 位
    /// 十六进制，第八位后加连字符。已是 UDID 形式或旧式 40 位时原样返回。
    nonisolated static func normalizeUDID(_ value: String) -> String {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        let hex = trimmed.replacingOccurrences(of: "-", with: "")
        let isHex = hex.allSatisfy { $0.isHexDigit }
        if isHex, hex.count == 32 {
            let head = hex.prefix(8)
            let tail = hex.dropFirst(8).prefix(16)
            return "\(head)-\(tail)"
        }
        return trimmed
    }

    /// 链路自检：走完整条链到 RSD 服务发现，报告服务数与关键服务是否齐全。
    /// 取代 M1 时代只看配对文件字段的旧诊断（那条「缺少远程配对字段」提示
    /// 对本机配对材料是误报）。
    func probeConnection() async -> String {
        guard vpn.status == .connected else { return "回环隧道未连接" }
        guard let material = pairing.material else {
            return pairing.hasPairing ? "配对材料不可用，请重新本机配对" : "未完成本机配对"
        }
        do {
            let session = try await RSDInstallSession.connect(material: material)
            defer { session.close() }
            pairing.recordDeviceUDID(session.handshake.uuid)
            let services = session.handshake.services
            let hasAFC = services[RSDInstallSession.afcServiceName] != nil
            let hasInst = services[RSDInstallSession.installationProxyServiceName] != nil
            if hasAFC && hasInst {
                return "RSD 握手成功，服务 \(services.count) 个（AFC/安装代理齐全）"
            }
            return "RSD 握手成功，服务 \(services.count) 个，但缺\(hasAFC ? "安装代理" : "AFC")服务"
        } catch {
            return "RSD 握手失败：\(Self.mapError(error).localizedDescription)"
        }
    }

    // MARK: - 错误分类

    /// 传输类失败（可重建会话重试）：字节流/TCP/TLS/隧道层错误与 RemoteXPC 连接级错误。
    /// 设备已明确回应的错误（AFC 状态码、安装拒绝、格式错误）不重试。
    nonisolated static func isTransportError(_ error: Error) -> Bool {
        switch error {
        case is ByteStreamError, is UserspaceTCP.TCPError, is CDTunnel.TunnelError,
             is TLSPSK.TLSError, is RPPairingEnvelope.EnvelopeError:
            return true
        case let xpc as RemoteXPC.XPCError:
            switch xpc {
            case .connectionClosed, .goAway, .streamReset: return true
            case .malformed, .serviceNotFound, .checkinFailed, .installFailed: return false
            }
        case let client as RPPairingClient.ClientError:
            switch client {
            case .handshakeFailed: return true
            case .pairVerifyFailed, .notPaired, .badResponse: return false
            }
        default:
            return false
        }
    }

    /// 把各层错误映射为 InstallError，文案带层信息，日志里能定位到层。
    nonisolated static func mapError(_ error: Error) -> InstallError {
        if let installError = error as? InstallError { return installError }
        switch error {
        case let client as RPPairingClient.ClientError:
            if case .pairVerifyFailed(let detail) = client {
                return .pairingUnsupported("配对验证失败（\(detail)），请在设置页重新本机配对。")
            }
            return .transport(client.localizedDescription)
        case let xpc as RemoteXPC.XPCError:
            switch xpc {
            case .installFailed(let detail):
                return .rejected(detail)
            case .serviceNotFound(let name):
                return .protocolError("RSD 服务表里没有 \(name)（服务清单已写入日志）。若电脑连着 Xcode/调试连接，请断开后重试。")
            case .checkinFailed(let detail):
                return .protocolError("RSD checkin 失败：\(detail)")
            case .malformed(let detail):
                return .protocolError(detail)
            case .connectionClosed, .goAway, .streamReset:
                return .transport(xpc.description)
            }
        case let afc as AFC.AFCError:
            if case .status(let code) = afc {
                return .rejected("AFC 返回错误码 \(code)")
            }
            return .protocolError(afc.description)
        case let stream as ByteStreamError:
            return .transport(stream.localizedDescription)
        default:
            return .transport(error.localizedDescription)
        }
    }
}
