import SwiftUI

/// 项目详情：应用信息、签名就绪状态、上次签名记录，底部固定「签名并安装」。
/// 详细签名设置（Bundle ID、插件、Entitlements 等）二期在此页扩展。
struct ProjectDetailView: View {
    let project: ProjectRecord

    @Environment(AppModel.self) private var model
    @Environment(AppleIDSession.self) private var account
    @Environment(RenewalEngine.self) private var engine
    @Environment(AppStore.self) private var store
    @Environment(LoopbackVPNManager.self) private var vpn
    @Environment(PairingStore.self) private var pairing

    @State private var resultMessage: String?
    @State private var resultSuccess = false
    @State private var showReplaceConfirm = false
    @State private var settings = ProjectSignSettings()
    @State private var settingsLoaded = false

    private var signedRecord: SignedAppRecord? {
        store.records.first { $0.originalIPAPath == project.fileURL.path }
            ?? store.records.first { $0.bundleID == project.bundleID }
    }

    private var canStartSign: Bool {
        account.isAuthenticated && vpn.status == .connected && pairing.hasPairing && !engine.isRunning
    }

    private var readinessHint: String {
        if !account.isAuthenticated { return "请先在「设置」登录 Apple ID。" }
        if vpn.status != .connected { return "请先连接 LocalDevVPN（或 StosVPN），再到「设置」检测隧道。" }
        if !pairing.hasPairing { return "请先在「设置」完成本机配对。" }
        return ""
    }

    var body: some View {
        ScrollView {
            VStack(spacing: LSTheme.stackSpacing) {
                headerCard
                infoCard
                signSettingsCard
                readinessCard
                if let signedRecord {
                    signedCard(signedRecord)
                }
                progressCard
                resultCard
            }
            .padding(.horizontal, LSTheme.pagePadding)
            .padding(.top, 8)
            .padding(.bottom, 24)
        }
        .scrollIndicators(.hidden)
        .navigationTitle(project.appName)
        .navigationBarTitleDisplayMode(.inline)
        .safeAreaInset(edge: .bottom) {
            VStack(spacing: 8) {
                GlassProminentButton(title: "签名并安装",
                                     systemImage: "signature",
                                     tint: LSTheme.teal,
                                     isLoading: engine.isRunning,
                                     isEnabled: canStartSign) {
                    Task { await startSign(replaceDifferentTeam: false) }
                }
                if !canStartSign && !engine.isRunning {
                    Text(readinessHint)
                        .font(.caption2)
                        .foregroundStyle(Color.lsSecondaryText)
                }
            }
            .padding(.horizontal, LSTheme.pagePadding)
            .padding(.vertical, 10)
        }
        .alert("删除旧包并重装？", isPresented: $showReplaceConfirm) {
            Button("删除旧包并重装", role: .destructive) {
                Task { await startSign(replaceDifferentTeam: true) }
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("设备上已有一个其他签名方安装的同名应用，系统拒绝直接覆盖。删除旧包后重装会丢失该应用的本地数据（账号侧数据不受影响）。")
        }
        .onDisappear {
            if settingsLoaded { model.projectStore.updateSettings(id: project.id, settings) }
        }
        .onAppear {
            if !settingsLoaded {
                settings = project.signSettings ?? ProjectSignSettings()
                settingsLoaded = true
            }
            Task { await vpn.refresh() }
        }
    }

    // MARK: - Cards

    private var headerCard: some View {
        HStack(spacing: 14) {
            ProjectIconView(iconURL: project.iconURL, appName: project.appName, size: 72)
            VStack(alignment: .leading, spacing: 4) {
                Text(project.title)
                    .font(.title3.weight(.bold))
                    .lineLimit(1)
                Text(project.bundleID)
                    .font(.caption.monospaced())
                    .foregroundStyle(Color.lsSecondaryText)
                    .lineLimit(1)
                    .truncationMode(.middle)
                HStack(spacing: 8) {
                    GlassPill(text: project.versionText, systemImage: nil, tint: LSTheme.indigo)
                    GlassPill(text: "插件 \(project.pluginCount)", systemImage: nil, tint: LSTheme.teal)
                    if project.hasWatchApp {
                        GlassPill(text: "Watch", systemImage: "applewatch", tint: LSTheme.amber)
                    }
                }
            }
            Spacer()
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private var infoCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            GlassSectionHeader(title: "应用信息")
            infoLine("文件名", project.fileName)
            infoLine("版本", "\(project.version) (\(project.buildNumber))")
            if !project.minimumOS.isEmpty {
                infoLine("最低系统", "iOS \(project.minimumOS)")
            }
            infoLine("大小", project.sizeText)
            infoLine("导入时间", Self.dateText(project.importedAt))
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private var signSettingsCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            GlassSectionHeader(title: "签名设置", subtitle: "留空用原包值；改动在签名时生效，续签沿用同一套")

            settingsField(title: "自定义 Bundle ID",
                          placeholder: project.bundleID,
                          text: $settings.customBundleID,
                          hint: "改成其他签名工具的带后缀 ID 可覆盖其副本并保留数据")
            settingsField(title: "应用名",
                          placeholder: project.appName,
                          text: $settings.customAppName,
                          hint: nil)
            settingsField(title: "输出文件名",
                          placeholder: "自动生成（不含 .ipa）",
                          text: $settings.outputFileName,
                          hint: nil)

            settingsToggle(title: "开启文件访问",
                           subtitle: "在「文件」App 中可见应用文档",
                           isOn: $settings.enableFileSharing)
            settingsToggle(title: "移除应用跳转",
                           subtitle: "删除 URL Scheme，其他应用无法唤起它",
                           isOn: $settings.removeURLSchemes)
            settingsToggle(title: "修复文件导入",
                           subtitle: "修复类型声明冲突，让文件导入/打开正常",
                           isOn: $settings.fixFileImport)

            Divider().opacity(0.4)

            VStack(alignment: .leading, spacing: 6) {
                Text("签名账号").font(.subheadline.weight(.medium))
                if account.accounts.isEmpty {
                    Text("未登录，去「设置」登录")
                        .font(.caption2)
                        .foregroundStyle(Color.lsSecondaryText)
                } else {
                    Picker("签名账号", selection: $settings.appleID) {
                        Text("跟随当前账号（\(account.account)）").tag("")
                        ForEach(account.accounts) { entry in
                            Text(entry.appleID).tag(entry.appleID)
                        }
                    }
                    .pickerStyle(.menu)
                    .onChange(of: settings.appleID) { _, newValue in
                        if !newValue.isEmpty { account.activate(appleID: newValue) }
                    }
                }
            }
            if account.teams.count > 1 {
                Picker("开发团队", selection: $settings.teamID) {
                    Text("跟随当前团队").tag("")
                    ForEach(account.teams, id: \.teamID) { team in
                        Text(team.name).tag(team.teamID)
                    }
                }
                .pickerStyle(.menu)
            }
            if project.pluginCount > 0 || project.hasWatchApp {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(LSTheme.amber)
                    Text("这个包带扩展或 Watch 应用。ID 签名会重建描述文件，App Groups、推送、通用链接等原权益可能丢失，扩展功能可能受影响。")
                        .font(.caption2)
                        .foregroundStyle(Color.lsSecondaryText)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(10)
                .background(LSTheme.amber.opacity(0.08), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            }
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private func settingsField(title: String, placeholder: String, text: Binding<String>, hint: String?) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.subheadline.weight(.medium))
            TextField(placeholder, text: text)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .font(.footnote.monospaced())
                .padding(10)
                .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            if let hint {
                Text(hint)
                    .font(.caption2)
                    .foregroundStyle(Color.lsSecondaryText)
            }
        }
    }

    private func settingsToggle(title: String, subtitle: String, isOn: Binding<Bool>) -> some View {
        Toggle(isOn: isOn) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.subheadline.weight(.medium))
                Text(subtitle)
                    .font(.caption2)
                    .foregroundStyle(Color.lsSecondaryText)
            }
        }
        .tint(LSTheme.teal)
    }

    private var readinessCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            GlassSectionHeader(title: "签名环境")
            readinessRow(title: "Apple ID",
                         value: account.isAuthenticated ? account.account : "未登录",
                         ok: account.isAuthenticated)
            readinessRow(title: "开发团队",
                         value: account.selectedTeam.map { "\($0.name)（\($0.teamID)）" } ?? "未选择",
                         ok: account.selectedTeam != nil)
            readinessRow(title: "回环隧道",
                         value: vpn.status == .connected ? "已连接" : "未连接",
                         ok: vpn.status == .connected)
            readinessRow(title: "本机配对",
                         value: pairing.hasPairing ? "已配对" : "未配对",
                         ok: pairing.hasPairing)
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private func signedCard(_ record: SignedAppRecord) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            GlassSectionHeader(title: "上次签名")
            infoLine("状态", record.status == .expired ? "已过期" : "有效 · \(record.remainingText)")
            infoLine("有效期至", Self.dateText(record.profileExpiresAt))
            infoLine("续签次数", "\(record.renewalCount) 次")
            infoLine("自动续签", record.autoRenew ? "开" : "关")
            if let error = record.lastRenewalError {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(LSTheme.rose)
                    .fixedSize(horizontal: false, vertical: true)
            }
            ShareLink(item: URL(fileURLWithPath: record.signedIPAPath)) {
                Label("导出已签名 IPA", systemImage: "square.and.arrow.up")
                    .font(.subheadline.weight(.semibold))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 12)
                    .background(Color.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            }
            .disabled(!FileManager.default.fileExists(atPath: record.signedIPAPath))
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    @ViewBuilder
    private var progressCard: some View {
        if let progress = engine.progress, engine.isRunning {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    ProgressView().controlSize(.small)
                    Text(progress.appName.isEmpty ? "签名进度" : progress.appName)
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                }
                Text(progress.detail)
                    .font(.caption)
                    .foregroundStyle(Color.lsSecondaryText)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(LSTheme.cardPadding)
            .glassCard(cornerRadius: LSTheme.cornerL)
        }
    }

    @ViewBuilder
    private var resultCard: some View {
        if let message = resultMessage {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: resultSuccess ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                    .foregroundStyle(resultSuccess ? LSTheme.mint : LSTheme.rose)
                Text(message)
                    .font(.footnote)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
            }
            .padding(LSTheme.cardPadding)
            .glassCard(cornerRadius: LSTheme.cornerL, tint: (resultSuccess ? LSTheme.mint : LSTheme.rose).opacity(0.12))
        }
    }

    // MARK: - Actions

    private func startSign(replaceDifferentTeam: Bool) async {
        guard let teamID = account.selectedTeam?.teamID ?? (account.selectedTeamID.isEmpty ? nil : account.selectedTeamID) else {
            resultSuccess = false
            resultMessage = "请先登录 Apple ID 并选择开发团队。"
            return
        }
        resultMessage = nil
        showReplaceConfirm = false
        do {
            model.projectStore.updateSettings(id: project.id, settings)
            let record = try await engine.signAndInstall(ipaURL: project.fileURL,
                                                         appleID: account.account,
                                                         teamID: teamID,
                                                         settings: settings,
                                                         replaceDifferentTeam: replaceDifferentTeam)
            resultSuccess = true
            resultMessage = "「\(record.name)」签名并安装完成，有效期至 \(RenewalEngine.dateText(record.profileExpiresAt))。"
            store.load()
        } catch {
            AppLog.error("renewal", "签名并安装失败：\(error.localizedDescription)")
            resultSuccess = false
            resultMessage = error.localizedDescription
            if !replaceDifferentTeam, error.localizedDescription.contains("MismatchedApplicationIdentifierEntitlement") {
                showReplaceConfirm = true
            }
        }
    }

    // MARK: - Helpers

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

    private func readinessRow(title: String, value: String, ok: Bool) -> some View {
        HStack {
            Image(systemName: ok ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                .foregroundStyle(ok ? LSTheme.mint : LSTheme.amber)
            Text(title)
                .font(.footnote)
            Spacer()
            Text(value)
                .font(.caption)
                .foregroundStyle(Color.lsSecondaryText)
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }

    private static func dateText(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "zh_CN")
        formatter.dateFormat = "M月d日 HH:mm"
        return formatter.string(from: date)
    }
}
