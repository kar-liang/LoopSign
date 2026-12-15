import SwiftUI
import UniformTypeIdentifiers

struct SettingsView: View {
    @Environment(AppModel.self) private var model
    @Environment(AppStore.self) private var store
    @Environment(PairingStore.self) private var pairing
    @Environment(LoopbackVPNManager.self) private var vpn
    @Environment(AnisetteVault.self) private var anisette

    @State private var showPairingImporter = false
    @State private var pairingMessage: String?
    @State private var anisetteMessage: String?
    @State private var isTestingAnisette = false

    var body: some View {
        @Bindable var store = store

        ScrollView {
            VStack(spacing: LSTheme.stackSpacing) {
                header
                renewalSection(store: store)
                anisetteSection(store: store)
                backgroundSection
                pairingSection
                aboutSection
            }
            .padding(.horizontal, LSTheme.pagePadding)
            .padding(.top, 8)
            .padding(.bottom, 120)
        }
        .scrollIndicators(.hidden)
        .fileImporter(isPresented: $showPairingImporter,
                      allowedContentTypes: [.propertyList, .data],
                      allowsMultipleSelection: false) { result in
            handlePairingImport(result)
        }
    }

    private var header: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("设置")
                    .font(.system(size: 32, weight: .bold, design: .rounded))
                Text("续签策略 · 后台任务 · 配对文件")
                    .font(.subheadline)
                    .foregroundStyle(Color.lsSecondaryText)
            }
            Spacer()
        }
        .padding(.top, 6)
    }

    // MARK: - Renewal

    private func renewalSection(store: AppStore) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            GlassSectionHeader(title: "续签偏好")
            settingToggle(title: "自动续签",
                          subtitle: "到期前 36 小时自动刷新描述文件并重签",
                          isOn: Binding(get: { store.settings.autoRenewEnabled }, set: { store.settings.autoRenewEnabled = $0 }))
            settingToggle(title: "回环连接后立即检查",
                          subtitle: "隧道就绪后马上执行一轮到期续签",
                          isOn: Binding(get: { store.settings.renewOnLoopbackConnect }, set: { store.settings.renewOnLoopbackConnect = $0 }))
            settingToggle(title: "允许蜂窝网络续签",
                          subtitle: "关闭后仅在 Wi-Fi 下执行后台续签",
                          isOn: Binding(get: { store.settings.allowCellularRenewal }, set: { store.settings.allowCellularRenewal = $0 }))
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private func settingToggle(title: String, subtitle: String, isOn: Binding<Bool>) -> some View {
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

    // MARK: - Anisette

    private func anisetteSection(store: AppStore) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            GlassSectionHeader(title: "Anisette", subtitle: "Apple 登录风控数据；本机获取失败时自动改用远程服务")

            TextField("https://ani.sidestore.io",
                      text: Binding(get: { store.settings.anisetteServerURL }, set: { store.settings.anisetteServerURL = $0 }))
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(.URL)
                .font(.footnote.monospaced())
                .padding(12)
                .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 14, style: .continuous))

            Text("留空使用默认公共服务 \(LoopbackConstants.defaultAnisetteServer)；也可填自建 anisette-v3 服务地址（GET / 返回 X-Apple-I-MD* JSON）。")
                .font(.caption2)
                .foregroundStyle(Color.lsSecondaryText)
                .fixedSize(horizontal: false, vertical: true)

            if let latest = anisette.latest {
                infoRow("最近来源", latest.source == "remote" ? "远程服务" : "本机 AuthKit")
                infoRow("获取时间", RenewalEngine.dateText(latest.capturedAt))
            }

            if let anisetteMessage {
                Text(anisetteMessage)
                    .font(.caption)
                    .foregroundStyle(Color.lsSecondaryText)
                    .fixedSize(horizontal: false, vertical: true)
            }

            GlassButton(title: isTestingAnisette ? "测试中…" : "测试 anisette 获取",
                        systemImage: "waveform.badge.magnifyingglass",
                        isEnabled: !isTestingAnisette) {
                runAnisetteTest()
            }
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private func runAnisetteTest() {
        isTestingAnisette = true
        anisetteMessage = nil
        Task {
            if let headers = await anisette.current() {
                let source = headers.source == "remote" ? "远程服务" : "本机 AuthKit"
                anisetteMessage = "成功：来源 \(source)，OTP 长度 \(headers.oneTimePassword.count)，机器标识长度 \(headers.machineID.count)"
            } else {
                anisetteMessage = "失败：\(anisette.lastError ?? "未知错误")"
            }
            isTestingAnisette = false
        }
    }

    // MARK: - Background tasks

    private var backgroundSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            GlassSectionHeader(title: "后台任务", subtitle: "BGProcessing + BGAppRefresh")

            infoRow("下次续签", model.store.nextRenewalDate.map { RenewalEngine.dateText($0) } ?? "暂无记录")
            infoRow("上次检查", model.engine.lastRunAt.map { RenewalEngine.dateText($0) } ?? "尚未运行")
            infoRow("待续签", "\(model.store.dueRecords.count) 个")

            GlassButton(title: "重新安排后台任务", systemImage: "clock.arrow.2.circlepath") {
                model.scheduler.scheduleNext()
            }
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    // MARK: - Pairing

    private var pairingSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            GlassSectionHeader(title: "配对文件", subtitle: "iOS 17+ 远程配对文件，用于回环安装")

            if let info = pairing.info {
                infoRow("类型", info.kind == .remote ? "远程配对（RSD）" : (info.kind == .legacy ? "旧版 lockdown 配对" : "未知"))
                infoRow("设备 UDID", info.udid.isEmpty ? "未包含" : info.udid)
                infoRow("导入时间", RenewalEngine.dateText(info.importedAt))
                GlassButton(title: "移除配对文件", systemImage: "trash") {
                    pairing.remove()
                    pairingMessage = "配对文件已移除。"
                }
            } else {
                Text("尚未导入配对文件。导入后回环隧道才能访问设备安装服务。")
                    .font(.caption)
                    .foregroundStyle(Color.lsSecondaryText)
            }

            if let pairingMessage {
                Text(pairingMessage)
                    .font(.caption)
                    .foregroundStyle(Color.lsSecondaryText)
            }

            GlassProminentButton(title: pairing.hasPairing ? "更换配对文件" : "导入配对文件",
                                 systemImage: "doc.badge.plus",
                                 tint: LSTheme.indigo) {
                showPairingImporter = true
            }
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private func handlePairingImport(_ result: Result<[URL], Error>) {
        switch result {
        case .success(let urls):
            guard let url = urls.first else { return }
            do {
                try pairing.importFile(from: url)
                pairingMessage = "已导入：\(url.lastPathComponent)"
            } catch {
                pairingMessage = "导入失败：\(error.localizedDescription)"
            }
        case .failure(let error):
            pairingMessage = "导入失败：\(error.localizedDescription)"
        }
    }

    // MARK: - About

    private var aboutSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            GlassSectionHeader(title: "关于与诊断")
            infoRow("版本", Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "—")
            infoRow("Bundle ID", LoopbackConstants.tunnelBundleID.replacingOccurrences(of: ".loopback", with: ""))
            infoRow("回环网段", "\(LoopbackConstants.subnet)/24 → \(LoopbackConstants.gateway)")
            infoRow("RSD 端口", "\(LoopbackConstants.rsdPort)")
            infoRow("App Group", LoopbackConstants.appGroupID)
            infoRow("VPN 扩展", vpn.configured ? "已配置" : "未配置")

            Text("提示：内置回环 VPN 需要 App 与扩展都带有 NetworkExtension 权限（付费开发者账号或企业签名）。若当前安装包没有该权限，可改用外部回环 VPN（如 LocalDevVPN / StosVPN），App 仍通过 10.7.0.1 访问设备服务。")
                .font(.caption2)
                .foregroundStyle(Color.lsSecondaryText)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private func infoRow(_ title: String, _ value: String) -> some View {
        HStack(alignment: .top) {
            Text(title)
                .font(.caption)
                .foregroundStyle(Color.lsSecondaryText)
            Spacer(minLength: 12)
            Text(value)
                .font(.caption.monospaced())
                .multilineTextAlignment(.trailing)
                .lineLimit(2)
                .truncationMode(.middle)
        }
    }
}
