import SwiftUI

/// 设置页「回环隧道」区：隧道状态、链路诊断、工作原理（自原隧道页迁移）。
struct LoopbackSection: View {
    @Environment(AppModel.self) private var model
    @Environment(LoopbackVPNManager.self) private var vpn
    @Environment(PairingStore.self) private var pairing
    @Environment(AppStore.self) private var store

    @State private var rsdProbeText: String?
    @State private var isRSDProbing = false

    var body: some View {
        VStack(spacing: LSTheme.stackSpacing) {
            heroCard
            diagnosticsCard
            principleCard
        }
        .task {
            await vpn.refresh()
        }
    }

    // MARK: - Hero

    private var heroCard: some View {
        VStack(spacing: 18) {
            ZStack {
                Circle()
                    .strokeBorder(statusTint.opacity(0.22), lineWidth: 14)
                Circle()
                    .trim(from: 0, to: vpn.status == .connected ? 1 : 0.28)
                    .stroke(statusTint, style: StrokeStyle(lineWidth: 14, lineCap: .round))
                    .rotationEffect(.degrees(-90))
                    .animation(.spring(duration: 0.6), value: vpn.status)
                VStack(spacing: 6) {
                    Image(systemName: vpn.status == .connected ? "link.circle.fill" : "link.badge.plus")
                        .font(.system(size: 34, weight: .semibold))
                        .foregroundStyle(statusTint)
                    Text(statusTitle)
                        .font(.headline)
                    Text(verbatim: "10.7.0.1:\(LoopbackConstants.rsdPort)")
                        .font(.caption.monospaced())
                        .foregroundStyle(Color.lsSecondaryText)
                }
            }
            .frame(width: 168, height: 168)
            .padding(.top, 6)

            Text(statusDetail)
                .font(.footnote)
                .foregroundStyle(Color.lsSecondaryText)
                .multilineTextAlignment(.center)

            if vpn.isBundled {
                GlassProminentButton(title: vpn.builtInActive ? "关闭内置回环" : "开启内置回环",
                                     systemImage: vpn.builtInActive ? "link.badge.minus" : "link.badge.plus",
                                     tint: vpn.builtInActive ? LSTheme.rose : LSTheme.teal,
                                     isLoading: vpn.status.isBusy) {
                    Task {
                        if vpn.builtInActive {
                            await vpn.disconnect()
                        } else {
                            await vpn.connect()
                        }
                    }
                }
            }

            GlassButton(title: vpn.status.isBusy ? "正在检测…" : "检测隧道",
                        systemImage: "waveform.path.ecg",
                        isEnabled: !vpn.status.isBusy) {
                Task { await vpn.refresh() }
            }

            if let error = vpn.lastError, vpn.status != .connected {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(LSTheme.rose)
                    .multilineTextAlignment(.center)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerXL, tint: vpn.status == .connected ? LSTheme.teal.opacity(0.14) : nil)
    }

    // MARK: - Diagnostics

    private var diagnosticsCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            GlassSectionHeader(title: "链路诊断", subtitle: "验证 10.7.0.1 是否能穿过回环隧道到达设备本机")

            diagnosticRow(title: "隧道状态", value: statusTitle, tint: statusTint)
            diagnosticRow(title: "链路来源",
                          value: vpn.source == .direct ? "直连（免回环）" : (vpn.source == .builtIn ? "内置回环" : (vpn.source == .external ? "外部隧道（LocalDevVPN 等）" : "未连接")),
                          tint: vpn.source == .none ? LSTheme.amber : LSTheme.mint)
            if let detail = vpn.directProbeDetail {
                diagnosticRow(title: "直连探测 49152", value: detail,
                              tint: vpn.source == .direct ? LSTheme.mint : LSTheme.amber)
            }
            diagnosticRow(title: "配对文件",
                          value: pairing.hasPairing ? "已导入（\(pairing.info?.kind == .remote ? "远程配对" : "旧版配对")）" : "未导入",
                          tint: pairing.hasPairing ? LSTheme.mint : LSTheme.amber)

            if let result = vpn.lastProbe {
                diagnosticRow(title: "TCP 探测 10.7.0.1:\(LoopbackConstants.rsdPort)", value: result.summary, tint: result.reachable ? LSTheme.mint : LSTheme.rose)
            }
            if let rsdProbeText {
                diagnosticRow(title: "RSD 握手", value: rsdProbeText, tint: rsdProbeText.contains("成功") ? LSTheme.mint : LSTheme.amber)
            }

            GlassButton(title: isRSDProbing ? "握手中…" : "RSD 握手自检", systemImage: "point.3.connected.trianglepath.dotted", isEnabled: !isRSDProbing && vpn.status == .connected) {
                runRSDProbe()
            }
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private func diagnosticRow(title: String, value: String, tint: Color) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Circle()
                .fill(tint)
                .frame(width: 8, height: 8)
                .padding(.top, 5)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.caption)
                    .foregroundStyle(Color.lsSecondaryText)
                Text(value)
                    .font(.footnote.weight(.medium))
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
    }

    // MARK: - Principle

    private var principleCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            GlassSectionHeader(title: "工作原理")
            stepRow(index: 1, title: "免回环直连优先", text: "连 Wi-Fi 或开个人热点时，App 直连本机设备服务，不占 VPN 位（思路参考 zhosix/ldprobe，独立实现）。直连不通自动回退内置回环（10.7.0.1）或外部 LocalDevVPN。")
            stepRow(index: 2, title: "设备服务访问", text: "App 连接 10.7.0.1:49152，请求到达设备本机的远程配对服务（RSD），完成配对验证后即可安装应用。")
            stepRow(index: 3, title: "免电脑续签", text: "后台任务在到期前通过隧道完成：刷新描述文件 → zsign 重签 → 覆盖安装，全程不需要电脑。隧道未开时只发提醒，不会标记续签失败。")
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private func stepRow(index: Int, title: String, text: String) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Text("\(index)")
                .font(.system(.footnote, design: .rounded).weight(.bold))
                .foregroundStyle(.white)
                .frame(width: 24, height: 24)
                .background(LSTheme.teal, in: Circle())
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.subheadline.weight(.semibold))
                Text(text)
                    .font(.caption)
                    .foregroundStyle(Color.lsSecondaryText)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
    }

    // MARK: - Actions

    private func runRSDProbe() {
        isRSDProbing = true
        rsdProbeText = nil
        Task {
            let installer = IdeviceInstaller(vpn: vpn, pairing: pairing)
            rsdProbeText = await installer.probeConnection()
            isRSDProbing = false
        }
    }

    // MARK: - Status text

    private var statusTitle: String {
        switch vpn.status {
        case .connected: return vpn.source == .direct ? "直连就绪" : "隧道就绪"
        case .connecting, .reasserting: return "检测中"
        case .disconnecting: return "断开中"
        case .invalid: return "配置无效"
        case .disconnected, .unknown: return "未就绪"
        }
    }

    private var statusTint: Color {
        switch vpn.status {
        case .connected: return LSTheme.mint
        case .connecting, .reasserting, .disconnecting: return LSTheme.amber
        case .invalid: return LSTheme.rose
        default: return LSTheme.teal
        }
    }

    private var statusDetail: String {
        switch vpn.status {
        case .connected:
            switch vpn.source {
            case .direct: return "免回环直连已连通，不占 VPN 位，可以签名安装与自动续签。"
            case .builtIn: return "内置回环已连通，可以签名安装与自动续签。"
            default: return "外部隧道已连通，可以签名安装与自动续签。"
            }
        case .connecting, .reasserting:
            return "正在连接 / 探测 10.7.0.1:\(LoopbackConstants.rsdPort)…"
        case .disconnecting:
            return "正在关闭隧道…"
        case .invalid:
            return "隧道配置无效，请重新开启内置回环或检查外部 VPN 软件。"
        default:
            return vpn.isBundled
                ? "点「开启内置回环」一键连接；也可以先连接 LocalDevVPN 再检测。"
                : "请先打开 LocalDevVPN（或 StosVPN）并连接，再回到这里检测。"
        }
    }
}
