import SwiftUI

/// 设置页「回环隧道」区：内置 WireGuard 应答器状态、Loopback.conf 分享、
/// 链路诊断、工作原理。外部 LocalDevVPN 等隧道保留作备选。
struct LoopbackSection: View {
    @Environment(AppModel.self) private var model
    @Environment(LoopbackVPNManager.self) private var vpn
    @Environment(PairingStore.self) private var pairing
    @Environment(AppStore.self) private var store

    @State private var rsdProbeText: String?
    @State private var isRSDProbing = false
    @State private var configURL: URL?
    @State private var configError: String?

    var body: some View {
        VStack(spacing: LSTheme.stackSpacing) {
            heroCard
            importCard
            diagnosticsCard
            principleCard
        }
        .task {
            configURL = try? WireGuardLoopbackConfig.writeConfigFile()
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
                    Text("10.7.0.1:\(LoopbackConstants.rsdPort)")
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

            GlassProminentButton(title: vpn.status.isBusy ? "正在检测…" : "检测隧道",
                                 systemImage: "waveform.path.ecg",
                                 tint: LSTheme.teal,
                                 isLoading: vpn.status.isBusy) {
                Task { await vpn.refresh() }
            }

            GlassButton(title: responderRunning ? "停止内置应答器" : "开启内置应答器",
                        systemImage: responderRunning ? "stop.circle" : "play.circle") {
                if responderRunning {
                    vpn.stopResponder()
                } else {
                    vpn.ensureResponderRunning()
                    Task { await vpn.refresh() }
                }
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

    // MARK: - Import to WireGuard

    private var importCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            GlassSectionHeader(title: "导入到 WireGuard",
                               subtitle: "官方 WireGuard 建隧道，环签内置应答器在 127.0.0.1:51820 应答")
            stepRow(index: 1, title: "安装官方 WireGuard", text: "从 App Store 安装 WireGuard。部分地区 App Store 没有 WireGuard 时，可改用下方备选的 LocalDevVPN。")
            stepRow(index: 2, title: "分享 Loopback.conf", text: "点下方按钮把 Loopback.conf 分享给 WireGuard 导入。配置只路由 10.7.0.1，不影响正常上网与 DNS；需开 Wi-Fi，飞行模式下隧道不工作。")
            stepRow(index: 3, title: "打开 Loopback 隧道", text: "在 WireGuard 里打开名为 Loopback 的隧道，再回环签点「检测隧道」。之后锁屏后台续签也会靠这条隧道。")

            if let configURL {
                ShareLink(item: configURL) {
                    Label("分享 Loopback.conf 到 WireGuard", systemImage: "square.and.arrow.up")
                        .font(.subheadline.weight(.semibold))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 12)
                }
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
                .tint(LSTheme.teal)
            } else {
                GlassButton(title: "生成 Loopback.conf", systemImage: "doc.badge.plus") {
                    do {
                        configURL = try WireGuardLoopbackConfig.writeConfigFile()
                        configError = nil
                    } catch {
                        configError = "生成配置失败：\(error.localizedDescription)"
                    }
                }
            }
            if let configError {
                Text(configError)
                    .font(.caption)
                    .foregroundStyle(LSTheme.rose)
            }
            Text("备选：已装 LocalDevVPN / StosVPN 的用户可继续用外部隧道，环签同样能通过 10.7.0.1 访问设备服务。")
                .font(.caption2)
                .foregroundStyle(Color.lsSecondaryText)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private var responderRunning: Bool {
        switch vpn.responder.state {
        case .listening, .starting, .portHeldByOther: return true
        case .stopped, .failed: return false
        }
    }

    // MARK: - Diagnostics

    private var diagnosticsCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            GlassSectionHeader(title: "链路诊断", subtitle: "验证 10.7.0.1 是否能穿过回环隧道到达设备本机")

            diagnosticRow(title: "隧道状态", value: statusTitle, tint: statusTint)
            diagnosticRow(title: "内置应答器", value: vpn.responder.state.summary,
                          tint: vpn.responder.state.isListening ? LSTheme.mint : LSTheme.amber)
            diagnosticRow(title: "应答统计",
                          value: "握手 \(vpn.responder.snapshot.handshakeCount) 次 · 反射 \(vpn.responder.snapshot.reflectedPacketCount) 包",
                          tint: LSTheme.teal)
            if let last = vpn.responder.snapshot.lastReflectedAt {
                diagnosticRow(title: "最近反射", value: last.formatted(date: .omitted, time: .standard), tint: LSTheme.teal)
            }
            diagnosticRow(title: "隧道接口地址", value: vpn.interfaceAddress ?? "无（WireGuard Loopback 未打开）",
                          tint: vpn.interfaceAddress == nil ? LSTheme.amber : LSTheme.mint)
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
            stepRow(index: 1, title: "WireGuard 回环隧道", text: "官方 WireGuard 用 Loopback.conf 建立只路由 10.7.0.1 的隧道，普通上网流量不经过它。环签内置应答器在 127.0.0.1:51820 应答握手并反射数据包。")
            stepRow(index: 2, title: "设备服务访问", text: "App 连接 10.7.0.1:49152，请求到达设备本机的远程配对服务（RSD），完成配对验证后即可安装应用。")
            stepRow(index: 3, title: "免电脑续签", text: "后台任务在到期前唤醒环签，重绑应答器端口并主动握手，再通过隧道完成刷新描述文件 → zsign 重签 → 覆盖安装。隧道未开时只发提醒，不会标记续签失败。")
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
        case .connected: return "隧道就绪"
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
            return "回环隧道已连通，可以签名安装与自动续签。"
        case .connecting, .reasserting:
            return "正在探测 10.7.0.1:\(LoopbackConstants.rsdPort)…"
        case .disconnecting:
            return "正在关闭隧道…"
        case .invalid:
            return "隧道配置无效，请检查 WireGuard 的 Loopback 配置或外部 VPN 软件。"
        default:
            return "请在官方 WireGuard 打开 Loopback 隧道（未导入先分享下方 Loopback.conf），或连接 LocalDevVPN，再回到这里检测。"
        }
    }
}
