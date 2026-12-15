import SwiftUI

struct HomeView: View {
    @Binding var selection: RootView.Tab
    @Environment(AppStore.self) private var store
    @Environment(LoopbackVPNManager.self) private var vpn
    @Environment(RenewalEngine.self) private var engine

    var body: some View {
        ScrollView {
            VStack(spacing: LSTheme.stackSpacing) {
                header
                loopbackHero
                statsRow
                signedAppsSection
                activitySection
            }
            .padding(.horizontal, LSTheme.pagePadding)
            .padding(.top, 8)
            .padding(.bottom, 120)
        }
        .scrollIndicators(.hidden)
        .refreshable {
            await vpn.refresh()
            await vpn.fetchStats()
        }
    }

    // MARK: - Header

    private var header: some View {
        HStack(alignment: .center) {
            VStack(alignment: .leading, spacing: 2) {
                Text("回环签")
                    .font(.system(size: 32, weight: .bold, design: .rounded))
                Text("本地回环 · ID 签 · 自动续签")
                    .font(.subheadline)
                    .foregroundStyle(Color.lsSecondaryText)
            }
            Spacer()
            GlassPill(text: statusTitle, systemImage: statusIcon, tint: statusTint)
        }
        .padding(.top, 6)
    }

    // MARK: - Loopback hero

    private var loopbackHero: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                GlassIconBadge(systemImage: "dot.radiowaves.left.and.right", tint: statusTint, size: 46)
                VStack(alignment: .leading, spacing: 2) {
                    Text("本地回环隧道")
                        .font(.headline)
                    Text(statusDescription)
                        .font(.caption)
                        .foregroundStyle(Color.lsSecondaryText)
                }
                Spacer()
            }

            if vpn.status == .connected {
                HStack(spacing: 10) {
                    GlassProminentButton(title: "立即续签", systemImage: "arrow.triangle.2.circlepath", tint: LSTheme.teal) {
                        Task {
                            await engine.runIfNeeded(force: true)
                            store.load()
                        }
                    }
                    GlassButton(title: "断开", systemImage: "stop.fill") {
                        Task { await vpn.disconnect() }
                    }
                }
            } else {
                GlassProminentButton(title: vpn.status.isBusy ? "正在连接…" : "连接回环",
                                     systemImage: "link",
                                     tint: LSTheme.teal,
                                     isLoading: vpn.status.isBusy) {
                    Task { await vpn.connect() }
                }
            }

            if let error = vpn.lastError {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(LSTheme.rose)
            }

            if vpn.status == .connected, let stats = vpn.stats {
                Divider().opacity(0.4)
                HStack(spacing: 18) {
                    miniStat(title: "活动连接", value: "\(stats.activeConnections)")
                    miniStat(title: "累计连接", value: "\(stats.totalConnections)")
                    miniStat(title: "下行流量", value: Self.byteText(stats.bytesFromDevice))
                }
            }
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerXL,
                   tint: vpn.status == .connected ? LSTheme.teal.opacity(0.16) : nil,
                   interactive: true)
    }

    // MARK: - Stats

    private var statsRow: some View {
        HStack(spacing: 12) {
            statCard(title: "已签应用", value: "\(store.records.count)", systemImage: "app.badge.checkmark", tint: LSTheme.indigo)
            statCard(title: "自动续签", value: "\(store.records.filter(\.autoRenew).count)", systemImage: "arrow.triangle.2.circlepath", tint: LSTheme.mint)
            statCard(title: "下次续签", value: nextRenewalText, systemImage: "clock.badge.checkmark", tint: LSTheme.amber)
        }
    }

    // MARK: - Signed apps

    private var signedAppsSection: some View {
        VStack(spacing: 12) {
            GlassSectionHeader(title: "已签应用", subtitle: "到期前 36 小时自动续签，保持回环在线即可")
            if store.records.isEmpty {
                emptyCard
            } else {
                ForEach(store.records) { record in
                    SignedAppCard(record: record)
                }
            }
        }
    }

    private var emptyCard: some View {
        VStack(spacing: 12) {
            GlassIconBadge(systemImage: "shippingbox", tint: LSTheme.indigo, size: 52)
            Text("还没有已签应用")
                .font(.headline)
            Text("导入一个 IPA，用 Apple ID 完成首次签名后，这里会显示到期倒计时并自动续签。")
                .font(.caption)
                .foregroundStyle(Color.lsSecondaryText)
                .multilineTextAlignment(.center)
            GlassButton(title: "去签名", systemImage: "signature") {
                selection = .sign
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 24)
        .padding(.horizontal, LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    // MARK: - Activity

    private var activitySection: some View {
        VStack(spacing: 12) {
            GlassSectionHeader(title: "最近动态")
            if store.events.isEmpty {
                Text("暂无续签记录")
                    .font(.caption)
                    .foregroundStyle(Color.lsSecondaryText)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(LSTheme.cardPadding)
                    .glassCard(cornerRadius: LSTheme.cornerM)
            } else {
                VStack(spacing: 0) {
                    ForEach(store.events.prefix(5)) { event in
                        HStack(alignment: .top, spacing: 10) {
                            Image(systemName: event.success ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                                .foregroundStyle(event.success ? LSTheme.mint : LSTheme.amber)
                                .font(.footnote)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(event.appName)
                                    .font(.footnote.weight(.semibold))
                                Text(event.message)
                                    .font(.caption)
                                    .foregroundStyle(Color.lsSecondaryText)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            Spacer()
                            Text(Self.timeText(event.date))
                                .font(.caption2)
                                .foregroundStyle(Color.lsSecondaryText)
                        }
                        .padding(.vertical, 10)
                        if event.id != store.events.prefix(5).last?.id {
                            Divider().opacity(0.4)
                        }
                    }
                }
                .padding(.horizontal, LSTheme.cardPadding)
                .padding(.vertical, 6)
                .glassCard(cornerRadius: LSTheme.cornerL)
            }
        }
    }

    // MARK: - Building blocks

    private func statCard(title: String, value: String, systemImage: String, tint: Color) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Image(systemName: systemImage)
                .font(.footnote.weight(.semibold))
                .foregroundStyle(tint)
            Text(value)
                .font(.system(.title3, design: .rounded).weight(.bold))
                .lineLimit(1)
                .minimumScaleFactor(0.6)
            Text(title)
                .font(.caption2)
                .foregroundStyle(Color.lsSecondaryText)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .glassCard(cornerRadius: LSTheme.cornerM)
    }

    private func miniStat(title: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(value)
                .font(.system(.subheadline, design: .rounded).weight(.semibold))
            Text(title)
                .font(.caption2)
                .foregroundStyle(Color.lsSecondaryText)
        }
    }

    // MARK: - Status text

    private var statusTitle: String {
        switch vpn.status {
        case .connected: return "回环在线"
        case .connecting, .reasserting: return "连接中"
        case .disconnecting: return "断开中"
        case .invalid: return "配置异常"
        case .disconnected, .unknown: return "未连接"
        }
    }

    private var statusIcon: String {
        vpn.status == .connected ? "checkmark.circle.fill" : "circle.dashed"
    }

    private var statusTint: Color {
        switch vpn.status {
        case .connected: return LSTheme.mint
        case .connecting, .reasserting, .disconnecting: return LSTheme.amber
        case .invalid: return LSTheme.rose
        default: return LSTheme.teal
        }
    }

    private var statusDescription: String {
        switch vpn.status {
        case .connected:
            return "10.7.0.0/24 已接入本机回环，其他上网流量不经过隧道"
        case .connecting:
            return "正在向系统申请隧道…"
        case .reasserting:
            return "系统正在重建隧道…"
        case .disconnecting:
            return "正在断开…"
        case .invalid:
            return "VPN 配置无效，请在设置中移除后重试"
        default:
            return "连接后即可访问本机设备服务，实现免电脑自动续签"
        }
    }

    private var nextRenewalText: String {
        guard let next = store.nextRenewalDate else { return "—" }
        let interval = next.timeIntervalSinceNow
        if interval <= 0 { return "现在" }
        let hours = Int(interval) / 3600
        if hours >= 24 { return "\(hours / 24) 天" }
        if hours >= 1 { return "\(hours) 小时" }
        return "\(max(1, Int(interval) / 60)) 分"
    }

    static func byteText(_ bytes: UInt64) -> String {
        if bytes >= 1_048_576 { return String(format: "%.1f MB", Double(bytes) / 1_048_576) }
        if bytes >= 1024 { return String(format: "%.1f KB", Double(bytes) / 1024) }
        return "\(bytes) B"
    }

    static func timeText(_ date: Date) -> String {
        let formatter = RelativeDateTimeFormatter()
        formatter.locale = Locale(identifier: "zh_CN")
        formatter.unitsStyle = .short
        return formatter.localizedString(for: date, relativeTo: Date())
    }
}
