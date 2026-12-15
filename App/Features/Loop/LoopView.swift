import SwiftUI

struct LoopView: View {
    @Environment(AppModel.self) private var model
    @Environment(LoopbackVPNManager.self) private var vpn
    @Environment(PairingStore.self) private var pairing
    @Environment(AppStore.self) private var store

    @State private var probeResult: LoopbackProbeResult?
    @State private var isProbing = false
    @State private var rsdProbeText: String?
    @State private var isRSDProbing = false

    var body: some View {
        ScrollView {
            VStack(spacing: LSTheme.stackSpacing) {
                header
                heroCard
                diagnosticsCard
                renewalCard
                principleCard
            }
            .padding(.horizontal, LSTheme.pagePadding)
            .padding(.top, 8)
            .padding(.bottom, 120)
        }
        .scrollIndicators(.hidden)
    }

    // MARK: - Header

    private var header: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("本地回环")
                    .font(.system(size: 32, weight: .bold, design: .rounded))
                Text("免电脑访问本机设备服务的传输层")
                    .font(.subheadline)
                    .foregroundStyle(Color.lsSecondaryText)
            }
            Spacer()
        }
        .padding(.top, 6)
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
                    Text("10.7.0.1 → 127.0.0.1")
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

            if vpn.status == .connected {
                GlassButton(title: "断开回环隧道", systemImage: "stop.fill") {
                    Task { await vpn.disconnect() }
                }
            } else {
                GlassProminentButton(title: vpn.status.isBusy ? "正在连接…" : "连接内置回环 VPN",
                                     systemImage: "lock.shield.fill",
                                     tint: LSTheme.teal,
                                     isLoading: vpn.status.isBusy) {
                    Task { await vpn.connect() }
                }
            }

            if let error = vpn.lastError {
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
            GlassSectionHeader(title: "链路诊断", subtitle: "验证 10.7.0.1 是否能穿过隧道到达设备本机")

            diagnosticRow(title: "隧道状态", value: statusTitle, tint: statusTint)
            diagnosticRow(title: "配对文件",
                          value: pairing.hasPairing ? "已导入（\(pairing.info?.kind == .remote ? "远程配对" : "旧版配对")）" : "未导入",
                          tint: pairing.hasPairing ? LSTheme.mint : LSTheme.amber)

            if let result = probeResult {
                diagnosticRow(title: "TCP 探测 10.7.0.1:\(LoopbackConstants.rsdPort)", value: result.summary, tint: result.reachable ? LSTheme.mint : LSTheme.rose)
            }
            if let rsdProbeText {
                diagnosticRow(title: "RSD 握手", value: rsdProbeText, tint: rsdProbeText.contains("成功") ? LSTheme.mint : LSTheme.amber)
            }
            if let stats = vpn.stats, vpn.status == .connected {
                diagnosticRow(title: "中继统计",
                              value: "活动 \(stats.activeConnections) · 累计 \(stats.totalConnections) · 下行 \(HomeView.byteText(stats.bytesFromDevice))",
                              tint: LSTheme.teal)
            }

            HStack(spacing: 10) {
                GlassButton(title: isProbing ? "探测中…" : "探测回环端口", systemImage: "waveform.path.ecg", isEnabled: !isProbing) {
                    runProbe()
                }
                GlassButton(title: isRSDProbing ? "握手中…" : "RSD 握手自检", systemImage: "point.3.connected.trianglepath.dotted", isEnabled: !isRSDProbing && vpn.status == .connected) {
                    runRSDProbe()
                }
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

    // MARK: - Renewal

    private var renewalCard: some View {
        @Bindable var store = store

        return VStack(alignment: .leading, spacing: 12) {
            GlassSectionHeader(title: "自动续签", subtitle: "到期前 36 小时自动刷新描述文件并重签")

            Toggle(isOn: $store.settings.autoRenewEnabled) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("启用自动续签").font(.subheadline.weight(.medium))
                    Text("后台任务与回环连接时自动检查到期记录")
                        .font(.caption2)
                        .foregroundStyle(Color.lsSecondaryText)
                }
            }
            .tint(LSTheme.teal)

            Toggle(isOn: $store.settings.renewOnLoopbackConnect) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("连上回环立即检查").font(.subheadline.weight(.medium))
                    Text("隧道就绪后马上执行一轮到期续签")
                        .font(.caption2)
                        .foregroundStyle(Color.lsSecondaryText)
                }
            }
            .tint(LSTheme.teal)

            Divider().opacity(0.4)

            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("待续签记录").font(.caption).foregroundStyle(Color.lsSecondaryText)
                    Text("\(store.dueRecords.count) 个")
                        .font(.system(.subheadline, design: .rounded).weight(.semibold))
                }
                Spacer()
                VStack(alignment: .trailing, spacing: 2) {
                    Text("上次检查").font(.caption).foregroundStyle(Color.lsSecondaryText)
                    Text(model.engine.lastRunAt.map { HomeView.timeText($0) } ?? "尚未运行")
                        .font(.system(.subheadline, design: .rounded).weight(.semibold))
                }
            }

            if let progress = model.engine.progress {
                progressRow(progress)
            }

            GlassProminentButton(title: "立即检查并续签", systemImage: "arrow.triangle.2.circlepath", tint: LSTheme.indigo, isLoading: model.engine.isRunning) {
                Task {
                    await model.engine.runIfNeeded(force: true)
                    model.scheduler.scheduleNext()
                }
            }
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private func progressRow(_ progress: RenewalEngine.Progress) -> some View {
        HStack(spacing: 10) {
            Image(systemName: progressIcon(progress.phase))
                .foregroundStyle(progressTint(progress.phase))
            VStack(alignment: .leading, spacing: 2) {
                Text(progress.appName.isEmpty ? "续签引擎" : progress.appName)
                    .font(.footnote.weight(.semibold))
                Text(progress.detail)
                    .font(.caption2)
                    .foregroundStyle(Color.lsSecondaryText)
            }
            Spacer()
        }
        .padding(10)
        .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    private func progressIcon(_ phase: RenewalEngine.Phase) -> String {
        switch phase {
        case .idle: return "pause.circle"
        case .preparing, .refreshingProfile, .signing, .installing: return "arrow.triangle.2.circlepath"
        case .finished: return "checkmark.circle.fill"
        case .failed: return "exclamationmark.triangle.fill"
        }
    }

    private func progressTint(_ phase: RenewalEngine.Phase) -> Color {
        switch phase {
        case .finished: return LSTheme.mint
        case .failed: return LSTheme.rose
        default: return LSTheme.teal
        }
    }

    // MARK: - Principle

    private var principleCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            GlassSectionHeader(title: "工作原理")
            stepRow(index: 1, title: "回环隧道", text: "PacketTunnel 只接管 10.7.0.0/24，不设置 DNS、不改默认路由。")
            stepRow(index: 2, title: "用户态 TCP 中继", text: "App 连接 10.7.0.1:端口，扩展把字节流中继到 127.0.0.1:同端口；设备服务看到的对端是 10.7.0.1，从而接受本机连接。")
            stepRow(index: 3, title: "免电脑续签", text: "后台任务在到期前通过回环完成：刷新描述文件 → zsign 重签 → 覆盖安装，全程不需要电脑。")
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

    private func runProbe() {
        isProbing = true
        probeResult = nil
        Task {
            let result = await LoopbackDiagnostics.probe()
            probeResult = result
            isProbing = false
        }
    }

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
        case .connected: return "回环在线"
        case .connecting: return "正在连接"
        case .reasserting: return "正在重建"
        case .disconnecting: return "正在断开"
        case .invalid: return "配置无效"
        case .disconnected, .unknown: return "未连接"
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
            return "隧道只连接本机设备服务，普通上网流量不经过这里。"
        case .connecting, .reasserting:
            return "首次连接需要在系统弹窗中允许添加 VPN 配置。"
        case .disconnecting:
            return "正在关闭隧道…"
        case .invalid:
            return "请在系统设置 → VPN 中移除旧配置后重新连接。"
        default:
            return "点击连接后，App 将可以通过 10.7.0.1 访问设备本机服务。"
        }
    }
}
