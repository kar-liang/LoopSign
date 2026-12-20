import SwiftUI

/// 「应用」页：已签名的应用记录。点开看有效期与签名文件，
/// 可立即续签、重新安装已签包、导出已签名 IPA。
struct SignedAppsView: View {
    @Environment(AppStore.self) private var store
    @Environment(RenewalEngine.self) private var engine
    @Environment(LoopbackVPNManager.self) private var vpn

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: LSTheme.stackSpacing) {
                    header
                    if store.records.isEmpty {
                        emptyCard
                    } else {
                        ForEach(store.records) { record in
                            NavigationLink(value: record.id) {
                                SignedAppRow(record: record)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    activitySection
                }
                .padding(.horizontal, LSTheme.pagePadding)
                .padding(.top, 8)
                .padding(.bottom, 120)
            }
            .scrollIndicators(.hidden)
            .refreshable {
                await vpn.refresh()
                store.load()
            }
            .navigationDestination(for: UUID.self) { id in
                if let record = store.records.first(where: { $0.id == id }) {
                    SignedAppDetailView(recordID: record.id)
                }
            }
        }
    }

    private var header: some View {
        HStack(alignment: .center) {
            VStack(alignment: .leading, spacing: 2) {
                Text("应用")
                    .font(.system(size: 32, weight: .bold, design: .rounded))
                Text("已签名的应用与续签状态")
                    .font(.subheadline)
                    .foregroundStyle(Color.lsSecondaryText)
            }
            Spacer()
            if vpn.status == .connected {
                GlassButton(title: "全部续签", systemImage: "arrow.triangle.2.circlepath", isEnabled: !engine.isRunning) {
                    Task {
                        await engine.runIfNeeded(force: true)
                        store.load()
                    }
                }
            }
        }
        .padding(.top, 6)
    }

    private var emptyCard: some View {
        VStack(spacing: 12) {
            GlassIconBadge(systemImage: "app.badge.checkmark", tint: LSTheme.indigo, size: 52)
            Text("还没有已签应用")
                .font(.headline)
            Text("到「项目」页导入 IPA 并签名安装，签好的应用会出现在这里。")
                .font(.footnote)
                .foregroundStyle(Color.lsSecondaryText)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    @ViewBuilder
    private var activitySection: some View {
        if !store.events.isEmpty {
            VStack(alignment: .leading, spacing: 12) {
                GlassSectionHeader(title: "最近动态")
                ForEach(store.events.prefix(8)) { event in
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: event.success ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                            .foregroundStyle(event.success ? LSTheme.mint : LSTheme.rose)
                            .font(.caption)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(event.appName) · \(event.message)")
                                .font(.caption)
                                .fixedSize(horizontal: false, vertical: true)
                            Text(Self.timeText(event.date))
                                .font(.caption2)
                                .foregroundStyle(Color.lsSecondaryText)
                        }
                        Spacer(minLength: 0)
                    }
                }
            }
            .padding(LSTheme.cardPadding)
            .glassCard(cornerRadius: LSTheme.cornerL)
        }
    }

    static func timeText(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "zh_CN")
        formatter.dateFormat = "M月d日 HH:mm"
        return formatter.string(from: date)
    }
}

/// 已签应用行：图标、名称、已签名标记、到期倒计时。
struct SignedAppRow: View {
    let record: SignedAppRecord
    @Environment(ProjectStore.self) private var projectStore

    var body: some View {
        let project = projectStore.project(forBundleID: record.bundleID)
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                ProjectIconView(iconURL: project?.iconURL, appName: record.name)
                VStack(alignment: .leading, spacing: 2) {
                    Text(record.name)
                        .font(.headline)
                        .lineLimit(1)
                    Text(record.bundleID)
                        .font(.caption2.monospaced())
                        .foregroundStyle(Color.lsSecondaryText)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.caption)
                    .foregroundStyle(Color.lsSecondaryText)
            }
            ProgressView(value: progressValue)
                .tint(statusTint)
            HStack(spacing: 8) {
                GlassPill(text: "已签名", systemImage: "checkmark.seal.fill", tint: LSTheme.mint)
                GlassPill(text: record.remainingText, systemImage: nil, tint: statusTint)
                Spacer()
                Text(signedSizeText)
                    .font(.caption2)
                    .foregroundStyle(Color.lsSecondaryText)
            }
            if let error = record.lastRenewalError {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(LSTheme.rose)
                    .lineLimit(2)
            }
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private var signedSizeText: String {
        let url = URL(fileURLWithPath: record.signedIPAPath)
        guard let size = try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize else { return "" }
        return ByteCountFormatter.string(fromByteCount: Int64(size), countStyle: .file)
    }

    private var progressValue: Double {
        let total = RenewalPolicy.freeProfileLifetime
        let remaining = min(max(record.remaining, 0), total)
        return remaining / total
    }

    private var statusTint: Color {
        switch record.status {
        case .active: return LSTheme.mint
        case .expiringSoon: return LSTheme.amber
        case .expired, .failed: return LSTheme.rose
        }
    }
}

/// 已签应用详情：有效期、签名文件、续签与重装操作。
struct SignedAppDetailView: View {
    let recordID: UUID

    @Environment(AppStore.self) private var store
    @Environment(RenewalEngine.self) private var engine
    @Environment(ProjectStore.self) private var projectStore
    @Environment(\.dismiss) private var dismiss

    @State private var showDeleteConfirm = false

    private var record: SignedAppRecord? {
        store.records.first { $0.id == recordID }
    }

    var body: some View {
        ScrollView {
            VStack(spacing: LSTheme.stackSpacing) {
                if let record {
                    headerCard(record)
                    detailCard(record)
                    actionsCard(record)
                    progressCard
                } else {
                    Text("记录已删除")
                        .foregroundStyle(Color.lsSecondaryText)
                }
            }
            .padding(.horizontal, LSTheme.pagePadding)
            .padding(.top, 8)
            .padding(.bottom, 120)
        }
        .scrollIndicators(.hidden)
        .navigationTitle(record?.name ?? "应用")
        .toolbar(.hidden, for: .tabBar)
        .navigationBarTitleDisplayMode(.inline)
        .alert("删除签名记录？", isPresented: $showDeleteConfirm) {
            Button("删除", role: .destructive) {
                if let record {
                    try? FileManager.default.removeItem(atPath: record.signedIPAPath)
                    store.remove(id: record.id)
                }
                dismiss()
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("将删除这条续签记录和已签名 IPA 文件。设备上已安装的应用不受影响，但到期后不会再自动续签。")
        }
    }

    private func headerCard(_ record: SignedAppRecord) -> some View {
        let project = projectStore.project(forBundleID: record.bundleID)
        return HStack(spacing: 14) {
            ProjectIconView(iconURL: project?.iconURL, appName: record.name, size: 72)
            VStack(alignment: .leading, spacing: 4) {
                Text(record.name)
                    .font(.title3.weight(.bold))
                    .lineLimit(1)
                Text(record.bundleID)
                    .font(.caption.monospaced())
                    .foregroundStyle(Color.lsSecondaryText)
                    .lineLimit(1)
                    .truncationMode(.middle)
                HStack(spacing: 8) {
                    GlassPill(text: "已签名", systemImage: "checkmark.seal.fill", tint: LSTheme.mint)
                    GlassPill(text: record.remainingText, systemImage: nil, tint: record.status == .expired ? LSTheme.rose : LSTheme.teal)
                }
            }
            Spacer()
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private func detailCard(_ record: SignedAppRecord) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            GlassSectionHeader(title: "签名信息")
            infoLine("版本", record.version.isEmpty ? "—" : record.version)
            infoLine("Apple ID", record.appleID)
            infoLine("团队", record.teamID)
            infoLine("签名时间", SignedAppsView.timeText(record.signedAt))
            infoLine("有效期至", SignedAppsView.timeText(record.profileExpiresAt))
            infoLine("续签次数", "\(record.renewalCount) 次")
            infoLine("已签名文件", URL(fileURLWithPath: record.signedIPAPath).lastPathComponent)
            if let error = record.lastRenewalError {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(LSTheme.rose)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private func actionsCard(_ record: SignedAppRecord) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            GlassSectionHeader(title: "操作")
            GlassButton(title: record.autoRenew ? "自动续签 开" : "自动续签 关",
                        systemImage: record.autoRenew ? "checkmark.circle.fill" : "circle") {
                store.update(id: record.id) { $0.autoRenew.toggle() }
            }
            GlassProminentButton(title: "立即续签", systemImage: "arrow.clockwise", tint: LSTheme.teal, isEnabled: !engine.isRunning) {
                Task {
                    await engine.renew(record)
                    store.load()
                }
            }
            GlassButton(title: "重新安装已签包", systemImage: "arrow.down.app", isEnabled: !engine.isRunning) {
                Task { await engine.installSigned(record) }
            }
            ShareLink(item: ShareExport.friendlyURL(source: URL(fileURLWithPath: record.signedIPAPath), displayName: record.name)) {
                Label("导出已签名 IPA", systemImage: "square.and.arrow.up")
                    .font(.subheadline.weight(.semibold))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 12)
                    .background(Color.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            }
            .disabled(!FileManager.default.fileExists(atPath: record.signedIPAPath))
            GlassButton(title: "删除记录", systemImage: "trash") {
                showDeleteConfirm = true
            }
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    @ViewBuilder
    private var progressCard: some View {
        if let progress = engine.progress, engine.isRunning, progress.recordID == recordID {
            HStack(spacing: 10) {
                ProgressView().controlSize(.small)
                Text(progress.detail)
                    .font(.caption)
                    .foregroundStyle(Color.lsSecondaryText)
                Spacer()
            }
            .padding(LSTheme.cardPadding)
            .glassCard(cornerRadius: LSTheme.cornerL)
        }
    }

    private func infoLine(_ title: String, _ value: String) -> some View {
        HStack {
            Text(title)
                .font(.caption)
                .foregroundStyle(Color.lsSecondaryText)
            Spacer()
            Text(value)
                .font(.caption.monospaced())
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }
}
