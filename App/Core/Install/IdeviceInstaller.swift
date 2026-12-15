import Foundation
import Observation

/// 基于「本地回环隧道 + 远程配对（RSD）」的本机安装通道。
///
/// 前置条件：
/// 1. 回环隧道已连接（`LoopbackVPNManager.status == .connected`）；
/// 2. 已导入 iOS 17+ 远程配对文件（`PairingStore.info?.kind == .remote`）。
///
/// 当前进度：回环探测、配对校验、RSD 握手已接通；`installation_proxy` 的
/// 「AFC 上传到 /PublicStaging → Install → 等待 Complete」调用属于 M2 的真机校准项。
@MainActor
final class IdeviceInstaller: InstallService {

    private let vpn: LoopbackVPNManager
    private let pairing: PairingStore

    init(vpn: LoopbackVPNManager, pairing: PairingStore) {
        self.vpn = vpn
        self.pairing = pairing
    }

    func install(ipaURL: URL, bundleID: String) async throws {
        guard vpn.status == .connected else { throw InstallError.loopbackNotConnected }
        guard let raw = pairing.rawData(),
              let plist = try? PropertyListSerialization.propertyList(from: raw, format: nil) as? [String: Any] else {
            throw InstallError.pairingMissing
        }
        guard pairing.info?.kind == .remote else {
            throw InstallError.pairingUnsupported("需要 iOS 17+ 远程配对文件（当前为旧版 lockdown 配对）。")
        }
        guard let material = RSDClient.RemotePairingMaterial(plist: plist) else {
            throw InstallError.pairingUnsupported("配对文件缺少 udid / 公钥字段。")
        }

        let client = RSDClient(material: material)
        defer { client.close() }

        let checkin = try await client.checkin()
        guard checkin.services["com.apple.mobile.installation_proxy"] != nil else {
            throw InstallError.protocolError("RSD 服务表里没有 installation_proxy。")
        }

        // M2：AFC 上传 → installation_proxy Install → 轮询 Complete。需要真机校准 RSD 帧格式后接入。
        _ = ipaURL
        _ = bundleID
        throw InstallError.protocolError("RSD 已连通，但 installation_proxy 安装调用尚未接入（M2 真机校准项）。")
    }

    /// 仅做链路自检：回环连通 + 配对就绪 + RSD 握手成功。
    func probeConnection() async -> String {
        guard vpn.status == .connected else { return "回环隧道未连接" }
        guard pairing.hasPairing else { return "未导入配对文件" }
        guard let raw = pairing.rawData(),
              let plist = try? PropertyListSerialization.propertyList(from: raw, format: nil) as? [String: Any],
              let material = RSDClient.RemotePairingMaterial(plist: plist) else {
            return "配对文件缺少远程配对字段"
        }
        let client = RSDClient(material: material)
        defer { client.close() }
        do {
            let result = try await client.checkin()
            return "RSD 握手成功，服务 \(result.services.count) 个"
        } catch {
            return "RSD 握手失败：\(error.localizedDescription)"
        }
    }
}
