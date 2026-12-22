import PhotosUI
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
    @State private var iconPickerItem: PhotosPickerItem?
    @State private var customIconImage: UIImage?

    private var signedRecord: SignedAppRecord? {
        store.records.first { $0.originalIPAPath == project.fileURL.path }
            ?? store.records.first { $0.bundleID == project.bundleID }
    }

    private var canStartSign: Bool {
        account.isAuthenticated && vpn.status == .connected && pairing.hasPairing && !engine.isRunning
    }

    /// 项目固定的团队是否已失效：固定了团队、团队列表已加载、且不在列表中。
    /// 项目同时固定了其他账号时，当前账号的团队列表查不到该团队属正常，
    /// 不算失效（签名时按固定账号的团队校验）。
    private var fixedTeamIsStale: Bool {
        guard !settings.teamID.isEmpty, !account.teams.isEmpty else { return false }
        guard settings.appleID.isEmpty || settings.appleID == account.account else { return false }
        return !account.teams.contains { $0.teamID == settings.teamID }
    }

    /// 就绪卡「开发团队」行显示项目实际生效团队：固定了团队就显示它并标注，
    /// 否则显示当前账号的选中团队（0.2.4 审计修复：此前只显示当前团队，
    /// 固定团队失效时界面看不出问题出在哪）。
    private var effectiveTeamDisplay: (value: String, ok: Bool) {
        if settings.teamID.isEmpty {
            return (account.selectedTeam.map { "\($0.name)（\($0.teamID)）" } ?? "未选择",
                    account.selectedTeam != nil)
        }
        if let team = account.teams.first(where: { $0.teamID == settings.teamID }) {
            return ("\(team.name)（\(team.teamID)）· 固定", true)
        }
        if !settings.appleID.isEmpty, settings.appleID != account.account {
            return ("\(settings.teamID) · 固定（随账号 \(settings.appleID)）", true)
        }
        return ("\(settings.teamID) · 固定（不在可用团队中）", false)
    }

    private var readinessHint: String {
        if !account.isAuthenticated { return "请先在「设置」登录 Apple ID。" }
        if vpn.status != .connected { return "请先打开 WireGuard 的 Loopback 隧道（或连接 LocalDevVPN），再到「设置」检测隧道。" }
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
        .toolbar(.hidden, for: .tabBar)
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
            GlassSectionHeader(title: "签名设置", subtitle: "留空用原包值；包改动续签时生效，改账号或团队在下次从项目页签名时生效，自动续签沿用上次签名时的账号与团队")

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

            customIconRow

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
            // 单团队也要显示：旧 teamID 失效（团队被移除/换账号）时，用户需要
            // 能把固定团队改回「跟随当前团队」，否则签名永远卡在团队校验上。
            if !account.teams.isEmpty {
                Picker("开发团队", selection: $settings.teamID) {
                    Text("跟随当前团队").tag("")
                    ForEach(account.teams, id: \.teamID) { team in
                        Text(team.name).tag(team.teamID)
                    }
                }
                .pickerStyle(.menu)
                if fixedTeamIsStale {
                    Text("当前固定的团队（\(settings.teamID)）不在可用团队中，请改回「跟随当前团队」或重新选择。")
                        .font(.caption2)
                        .foregroundStyle(LSTheme.rose)
                        .fixedSize(horizontal: false, vertical: true)
                }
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

    private var customIconRow: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("自定义图标").font(.subheadline.weight(.medium))
            HStack(spacing: 12) {
                PhotosPicker(selection: $iconPickerItem, matching: .images) {
                    HStack(spacing: 12) {
                        Group {
                            if let customIconImage {
                                Image(uiImage: customIconImage)
                                    .resizable()
                                    .scaledToFill()
                            } else {
                                ProjectIconView(iconURL: project.iconURL, appName: project.title, size: 48)
                            }
                        }
                        .frame(width: 48, height: 48)
                        .clipShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
                        Text(settings.customIconFileName.isEmpty ? "选择图标" : "更换图标")
                            .font(.subheadline)
                    }
                    .contentShape(Rectangle())
                }
                VStack(alignment: .leading, spacing: 4) {
                    if !settings.customIconFileName.isEmpty {
                        Button("恢复原图标") {
                            model.projectStore.removeCustomIcon(fileName: settings.customIconFileName)
                            settings.customIconFileName = ""
                            customIconImage = nil
                        }
                        .font(.caption)
                        .foregroundStyle(Color.lsSecondaryText)
                    }
                }
                Spacer()
            }
            Text("签名时替换应用图标，续签沿用。")
                .font(.caption2)
                .foregroundStyle(Color.lsSecondaryText)
        }
        .onChange(of: iconPickerItem) { _, item in
            Task { await loadPickedIcon(item) }
        }
        .task {
            if !settings.customIconFileName.isEmpty {
                customIconImage = UIImage(contentsOfFile: model.projectStore.customIconURL(fileName: settings.customIconFileName).path)
            }
        }
    }

    private func loadPickedIcon(_ item: PhotosPickerItem?) async {
        guard let item, let data = try? await item.loadTransferable(type: Data.self),
              let image = UIImage(data: data) else { return }
        // 中心裁方并归一化为 1024 PNG。必须用 UIImage.draw（ honoring EXIF 方向），
        // 直接裁 cgImage 像素会让竖拍照片转 90°。
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        format.opaque = true
        let renderer = UIGraphicsImageRenderer(size: CGSize(width: 1024, height: 1024), format: format)
        let rendered = renderer.image { _ in
            let side = min(image.size.width, image.size.height)
            let scale = 1024 / side
            let drawSize = CGSize(width: image.size.width * scale, height: image.size.height * scale)
            let origin = CGPoint(x: (1024 - drawSize.width) / 2, y: (1024 - drawSize.height) / 2)
            image.draw(in: CGRect(origin: origin, size: drawSize))
        }
        guard let png = rendered.pngData(),
              let fileName = model.projectStore.saveCustomIcon(id: project.id, pngData: png) else { return }
        settings.customIconFileName = fileName
        customIconImage = rendered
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
                         value: effectiveTeamDisplay.value,
                         ok: effectiveTeamDisplay.ok)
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
            ShareLink(item: ShareExport.friendlyURL(source: URL(fileURLWithPath: record.signedIPAPath), displayName: record.name)) {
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
        // 团队守卫按生效账号判：项目固定了别的账号时，看该账号存的团队（引擎会再解析校验），
        // 不因当前账号没选团队就拦在 UI 层。
        let effectiveAppleID = settings.appleID.isEmpty ? account.account : settings.appleID
        let currentTeamID = account.selectedTeam?.teamID ?? (account.selectedTeamID.isEmpty ? nil : account.selectedTeamID)
        let effectiveTeamID: String?
        if !settings.teamID.isEmpty {
            effectiveTeamID = settings.teamID
        } else if effectiveAppleID == account.account {
            effectiveTeamID = currentTeamID
        } else {
            let stored = account.accounts.first(where: { $0.appleID == effectiveAppleID })?.teamID
            effectiveTeamID = (stored?.isEmpty == false ? stored : nil) ?? currentTeamID
        }
        guard let teamID = effectiveTeamID else {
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
