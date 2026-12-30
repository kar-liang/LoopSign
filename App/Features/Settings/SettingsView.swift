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
    @State private var showClearProvisioningConfirm = false
    @State private var isCheckingUpdate = false
    @State private var updateMessage: String?
    @State private var availableRelease: UpdateChecker.Release?
    @State private var selfTestLines: [String] = []
    @State private var isRunningSelfTest = false
    @State private var pairingPin: String?
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.openURL) private var openURL
    @State private var pairableHost = PairableHost()
    @State private var pairingKeepAlive = PairingKeepAlive()

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: LSTheme.stackSpacing) {
                    header
                    settingsRow(title: "账号与回环", subtitle: "Apple ID 登录、团队与回环隧道状态",
                                systemImage: "person.crop.circle", tint: LSTheme.indigo) {
                        accountPage
                    }
                    settingsRow(title: "续签", subtitle: "自动续签偏好、后台任务与 Anisette",
                                systemImage: "arrow.triangle.2.circlepath", tint: LSTheme.teal) {
                        renewalPage
                    }
                    settingsRow(title: "配对与自检", subtitle: "配对文件与安装链路自检",
                                systemImage: "link", tint: LSTheme.mint) {
                        pairingPage
                    }
                    settingsRow(title: "日志与关于", subtitle: "运行日志、版本与诊断信息",
                                systemImage: "doc.text", tint: LSTheme.amber) {
                        logPage
                    }
                }
                .padding(.horizontal, LSTheme.pagePadding)
                .padding(.top, 8)
                .padding(.bottom, 120)
            }
            .scrollIndicators(.hidden)
            .toolbar(.hidden, for: .navigationBar)
        }
        .onChange(of: scenePhase) { _, phase in
            if isRunningSelfTest { AppLog.info("install", "配对期间 scenePhase：\(phase)") }
        }
        .fileImporter(isPresented: $showPairingImporter,
                      allowedContentTypes: [.propertyList, .data],
                      allowsMultipleSelection: false) { result in
            handlePairingImport(result)
        }
    }

    private func settingsRow<Destination: View>(title: String, subtitle: String,
                                                systemImage: String, tint: Color,
                                                @ViewBuilder destination: @escaping () -> Destination) -> some View {
        NavigationLink {
            destination()
        } label: {
            HStack(spacing: 12) {
                Image(systemName: systemImage)
                    .font(.headline)
                    .foregroundStyle(tint)
                    .frame(width: 36, height: 36)
                    .background(tint.opacity(0.12), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.headline)
                        .foregroundStyle(Color.primary)
                    Text(subtitle)
                        .font(.caption2)
                        .foregroundStyle(Color.lsSecondaryText)
                }
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color.lsSecondaryText)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 12)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .glassCard(cornerRadius: LSTheme.cornerM)
    }

    private func subpage<Content: View>(title: String, @ViewBuilder content: () -> Content) -> some View {
        ScrollView {
            VStack(spacing: LSTheme.stackSpacing) {
                content()
            }
            .padding(.horizontal, LSTheme.pagePadding)
            .padding(.top, 8)
            .padding(.bottom, 120)
        }
        .scrollIndicators(.hidden)
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.inline)
    }

    private var accountPage: some View {
        subpage(title: "账号与回环") {
            AccountSection()
            LoopbackSection()
        }
    }

    private var renewalPage: some View {
        @Bindable var store = store
        return subpage(title: "续签") {
            renewalSection(store: store)
            backgroundSection
            anisetteSection(store: store)
        }
    }

    private var pairingPage: some View {
        subpage(title: "配对与自检") {
            pairingSection
            selfTestSection
        }
    }

    private var logPage: some View {
        subpage(title: "日志与关于") {
            logSection
            aboutSection
        }
    }

    private var header: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("设置")
                    .font(.system(size: 32, weight: .bold, design: .rounded))
                Text("账号 · 回环 · 续签 · 配对")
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
                          subtitle: "到期前 \(RenewalPolicy.leadLabel(hours: store.settings.renewalLeadHours))自动刷新描述文件并重签",
                          isOn: Binding(get: { store.settings.autoRenewEnabled }, set: { store.settings.autoRenewEnabled = $0 }))
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("自动续签提前量").font(.subheadline.weight(.medium))
                    Text("改大后，下次后台检查即可能续签").font(.caption2).foregroundStyle(Color.lsSecondaryText)
                }
                Spacer()
                Picker("自动续签提前量", selection: Binding(
                    get: { RenewalPolicy.normalizedLeadHours(store.settings.renewalLeadHours) },
                    set: { store.settings.renewalLeadHours = $0; model.scheduler.scheduleNext() })) {
                    ForEach(RenewalPolicy.leadOptionsHours, id: \.self) { hours in
                        Text(RenewalPolicy.leadLabel(hours: hours)).tag(hours)
                    }
                }
                .pickerStyle(.menu)
                .labelsHidden()
            }
            settingToggle(title: "隧道就绪后立即检查",
                          subtitle: "隧道就绪后马上执行一轮到期续签",
                          isOn: Binding(get: { store.settings.renewOnLoopbackConnect }, set: { store.settings.renewOnLoopbackConnect = $0 }))
            settingToggle(title: "允许蜂窝网络续签",
                          subtitle: "关闭后仅在 Wi-Fi 下执行后台续签",
                          isOn: Binding(get: { store.settings.allowCellularRenewal }, set: { store.settings.allowCellularRenewal = $0 }))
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
                    Text(model.engine.lastRunAt.map { SignedAppsView.timeText($0) } ?? "尚未运行")
                        .font(.system(.subheadline, design: .rounded).weight(.semibold))
                }
            }
            if let progress = model.engine.progress {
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
            GlassSectionHeader(title: "Anisette", subtitle: "Apple 登录风控数据；远程 v3 本机配给")

            TextField("留空使用默认顺序",
                      text: Binding(get: { store.settings.anisetteServerURL }, set: { store.settings.anisetteServerURL = $0 }))
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(.URL)
                .font(.footnote.monospaced())
                .padding(12)
                .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 14, style: .continuous))

            Text("填了只用这一台，不再回退；留空按默认顺序回退：\(LoopbackConstants.defaultAnisetteServers.joined(separator: " → "))。改动立即生效，无需重启。v3 配给在本机生成独立 identifier，邮箱与密码不会发给 anisette 服务器。旧 v1 共享身份服务已被 Apple 拒绝，不再使用。")
                .font(.caption2)
                .foregroundStyle(Color.lsSecondaryText)
                .fixedSize(horizontal: false, vertical: true)

            if let latest = anisette.latest {
                infoRow("最近来源", latest.source == "remote-v3" ? "远程 v3（本机配给）" : "本机 AuthKit")
                infoRow("客户端类型", latest.clientInfoKind)
                infoRow("配给状态", anisette.isProvisioned ? "已配给" : "未配给（首次登录时自动配给）")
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

            GlassButton(title: "清除配给状态",
                        systemImage: "trash",
                        isEnabled: !isTestingAnisette) {
                showClearProvisioningConfirm = true
            }
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
        .alert("清除配给状态？", isPresented: $showClearProvisioningConfirm) {
            Button("取消", role: .cancel) {}
            Button("清除", role: .destructive) {
                anisette.clearProvisioningState()
                anisetteMessage = "配给状态已清除，下次登录将用新 identifier 重新配给。"
            }
        } message: {
            Text("将删除钥匙串中的 v3 配给状态（identifier 与 adi_pb）。下次登录会生成新 identifier 并重新配给，相当于换一台新设备登录，新序列号 C02000000000 也在重新配给时才参与。已配给状态不清除不受影响。仅在登录持续失败（如 -22410 / -29004）时使用。")
        }
    }

    private func runAnisetteTest() {
        isTestingAnisette = true
        anisetteMessage = nil
        Task {
            if let headers = await anisette.current() {
                let source = headers.source == "remote-v3" ? "远程 v3（本机配给）" : "本机 AuthKit"
                anisetteMessage = "成功：来源 \(source)，客户端类型 \(headers.clientInfoKind)，OTP 长度 \(headers.oneTimePassword.count)，机器标识长度 \(headers.machineID.count)"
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
            GlassSectionHeader(title: "配对文件", subtitle: "iOS 17+ 远程配对文件，用于隧道安装")

            if let info = pairing.info {
                infoRow("类型", info.kind == .remote ? "远程配对（RSD）" : (info.kind == .legacy ? "旧版 lockdown 配对" : "未知"))
                infoRow("设备 UDID", info.udid.isEmpty ? "未包含" : info.udid)
                infoRow("导入时间", RenewalEngine.dateText(info.importedAt))
                GlassButton(title: "移除配对文件", systemImage: "trash") {
                    pairing.remove()
                    pairingMessage = "配对文件已移除。"
                }
            } else {
                Text("尚未导入配对文件。导入后才能通过回环隧道访问设备安装服务。")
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



    // MARK: - Install self-test (M2b)

    private var selfTestSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            GlassSectionHeader(title: "安装链路自检", subtitle: "本机配对 → 配对验证 → 隧道 → RSD 服务发现（M2e）")

            Text(vpn.status == .connected
                 ? "回环隧道就绪。可以开始本机配对或配对验证。"
                 : "先开启内置回环（或连接 LocalDevVPN），隧道就绪后再自检。")
                .font(.caption)
                .foregroundStyle(Color.lsSecondaryText)

            if let pairingPin {
                VStack(alignment: .leading, spacing: 8) {
                    Text("打开「设置 › 隐私与安全性 › 开发者模式」，点「与 LoopSign 配对」，输入下面这个配对码：")
                        .font(.caption)
                        .foregroundStyle(Color.lsSecondaryText)
                    Text(pairingPin)
                        .font(.system(size: 40, weight: .bold, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .center)
                }
            }

            if !selfTestLines.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(Array(selfTestLines.enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .font(.caption.monospaced())
                            .foregroundStyle(Color.lsSecondaryText)
                    }
                }
            }

            GlassProminentButton(title: "本机配对", systemImage: "link", tint: LSTheme.indigo) {
                runSelfTest(pairSetup: true)
            }
            .disabled(isRunningSelfTest)

            GlassButton(title: "配对验证 + 建监听", systemImage: "checkmark.shield") {
                runSelfTest(pairSetup: false)
            }
            .disabled(isRunningSelfTest || pairing.material == nil)
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private func runSelfTest(pairSetup: Bool) {
        isRunningSelfTest = true
        selfTestLines = []
        Task { @MainActor in
            defer { isRunningSelfTest = false; pairingPin = nil; pairableHost.stop(); pairingKeepAlive.stop() }
            do {
                if pairSetup {
                    pairingKeepAlive.start()
                    selfTestLines.append("广播配对服务，等待系统连入 …")
                    selfTestLines.append("请打开「设置 › 隐私与安全性 › 开发者模式」，点「与 LoopSign 配对」")
                    selfTestLines.append("配对码会通过通知显示，输回设置即可，不用切回来")
                    let keepAlive = pairingKeepAlive
                    let material = try await pairableHost.runPairing { pin in
                        Task { @MainActor in
                            pairingPin = pin
                            keepAlive.notifyPin(pin)
                        }
                    }
                    try pairing.save(material: material)
                    selfTestLines.append("本机配对成功，材料已保存（identifier \(material.identifier)）")
                }

                selfTestLines.append("连接 \(LoopbackConstants.gateway):\(LoopbackConstants.rsdPort) …")
                let client = try await RPPairingClient.connect(
                    prepareLoopback: { await vpn.prepareLoopbackForFallback() })
                defer { client.close() }
                selfTestLines.append("握手成功")

                if pairSetup {
                    guard let material = pairing.material else {
                        throw PairingError.material("配对材料保存后读取失败")
                    }
                    try await client.pairVerify(material: material)
                    selfTestLines.append("pair-verify 成功")
                } else {
                    guard let material = pairing.material else {
                        throw PairingError.material("没有可用的 RP 配对材料")
                    }
                    try await client.pairVerify(material: material)
                    selfTestLines.append("pair-verify 成功")
                }

                let port = try await client.createListener()
                selfTestLines.append("createListener 成功：隧道端口 \(port)")
                selfTestLines.append("M2b 自检通过 ✅")

                guard let psk = client.encryptionKey else {
                    throw PairingError.material("pair-verify 后缺少隧道 PSK")
                }
                selfTestLines.append("TLS-PSK 连接隧道端口 \(port) …")
                let tls = try await DeviceTransport.connectWithHandshake(
                    port: port,
                    prepareLoopback: { await vpn.prepareLoopbackForFallback() }) { stream in
                    try await TLSPSKStream.handshake(over: stream, psk: psk)
                }
                selfTestLines.append("TLS-PSK 握手成功\(tls.serverFinishedVerified ? "（Finished 已校验）" : "（Finished 不一致，已记录）")")
                let info = try await CDTunnel.handshake(over: tls)
                selfTestLines.append("CDTunnel 握手成功：本机 \(info.clientAddress)，服务端 \(info.serverAddress)，RSD 端口 \(info.serverRSDPort)，MTU \(info.mtu)")
                selfTestLines.append("M2c 自检通过 ✅")
                AppLog.info("install", "CDTunnel 握手成功：本机 \(info.clientAddress)，服务端 \(info.serverAddress)，RSD 端口 \(info.serverRSDPort)，MTU \(info.mtu)")
                let localAddr = try UserspaceTCP.parseIPv6(info.clientAddress)
                let remoteAddr = try UserspaceTCP.parseIPv6(info.serverAddress)
                let adapter = TunnelTCPAdapter(stream: tls, localAddress: localAddr, remoteAddress: remoteAddr, mtu: info.mtu)
                // 单连接流程（与 idevice 一致）：RSD 连接本身即 TCP 连通证明。
                // 不再单独开探针连接——探针关闭会被设备 remoted 当成对端离开而拆隧道
                // （2026-12-18 真机：服务发现后隧道被 reset，NWError 54）。
                let rsdConnection = try await adapter.connect(port: UInt16(clamping: info.serverRSDPort))
                selfTestLines.append("RSD 端口 TCP 连接成功（用户态 TCP）")
                AppLog.info("install", "RSD 端口 TCP 连接成功：\(info.serverAddress):\(info.serverRSDPort)")
                selfTestLines.append("M2d 自检通过 ✅")

                let handshake = try await RSDHandshake.perform(stream: rsdConnection)
                selfTestLines.append("RSD 服务发现成功：\(handshake.services.count) 个服务（协议版本 \(handshake.protocolVersion)）")
                AppLog.info("install", "RSD 服务发现成功：\(handshake.services.count) 个服务")
                AppLog.info("install", "RSD 服务清单：\(handshake.services.keys.sorted().joined(separator: ", "))")
                guard let afcService = handshake.services["com.apple.afc.shim.remote"] else {
                    throw RemoteXPC.XPCError.serviceNotFound("com.apple.afc.shim.remote")
                }
                guard let instService = handshake.services["com.apple.mobile.installation_proxy.shim.remote"] else {
                    throw RemoteXPC.XPCError.serviceNotFound("com.apple.mobile.installation_proxy.shim.remote")
                }
                selfTestLines.append("AFC 端口 \(afcService.port)，安装代理端口 \(instService.port)")

                let afcConnection = try await adapter.connect(port: afcService.port)
                try await RSDServiceConnection.checkin(over: afcConnection)
                let afc = AFCClient(stream: afcConnection)
                try await afc.ensurePublicStaging()
                let staging = try await afc.listDir("PublicStaging")
                selfTestLines.append("AFC 连接成功：PublicStaging 现有 \(staging.count) 项")
                AppLog.info("install", "AFC 连接成功，PublicStaging \(staging.count) 项")

                let instConnection = try await adapter.connect(port: instService.port)
                try await RSDServiceConnection.checkin(over: instConnection)
                let instProxy = InstallationProxyClient(stream: instConnection)
                let lookup = try await instProxy.lookup(bundleIds: ["com.loopsign.app"])
                selfTestLines.append(lookup["com.loopsign.app"] != nil ? "安装代理查询成功：已找到 LoopSign 本体" : "安装代理查询完成：未找到 LoopSign 本体（不影响安装通道）")
                selfTestLines.append("M2e 自检通过 ✅")
                selfTestLines.append("真实安装走「签名」页：选 IPA 签名并安装（M2f）")
                adapter.close()
            } catch {
                selfTestLines.append("失败：\(error.localizedDescription)")
                AppLog.error("install", "安装链路自检失败：\(error.localizedDescription)")
            }
        }
    }

    // MARK: - Logs

    private var logSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            GlassSectionHeader(title: "运行日志", subtitle: "常开记录，保留 3 天；导出前已脱敏")
            infoRow("今日错误", "\(AppLog.errorCountToday()) 条")
            HStack(spacing: 10) {
                ShareLink(item: AppLog.todayFileURL) {
                    Label("导出今日日志", systemImage: "square.and.arrow.up")
                        .font(.subheadline.weight(.medium))
                        .padding(.horizontal, 14)
                        .padding(.vertical, 10)
                        .background(Color.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                }
                GlassButton(title: "清空日志", systemImage: "trash") {
                    AppLog.clearAll()
                }
            }
            Text("登录、续签与隧道探测都会写入日志（不含密码与令牌）。出问题时导出日志即可定位。")
                .font(.caption2)
                .foregroundStyle(Color.lsSecondaryText)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    // MARK: - About

    private var aboutSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            GlassSectionHeader(title: "关于与诊断")
            infoRow("版本", Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "—")
            infoRow("Bundle ID", Bundle.main.bundleIdentifier ?? "—")
            infoRow("回环网段", "\(LoopbackConstants.subnet)/24 → \(LoopbackConstants.gateway)")
            infoRow("RSD 端口", "\(LoopbackConstants.rsdPort)")
            infoRow("App Group", LoopbackConstants.appGroupID)
            infoRow("设备链路", vpn.status == .connected ? (vpn.source == .direct ? "就绪（直连）" : (vpn.source == .builtIn ? "就绪（内置回环）" : "就绪（外部）")) : "未就绪")

            GlassButton(title: isCheckingUpdate ? "检查中…" : "检查更新",
                        systemImage: "arrow.down.circle",
                        isEnabled: !isCheckingUpdate) {
                runUpdateCheck()
            }

            if let updateMessage {
                Text(updateMessage)
                    .font(.caption)
                    .foregroundStyle(Color.lsSecondaryText)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Text("提示：续签与安装前请先开启内置回环（设置页一键开启）；签名不带 Network Extension 权限时改用 LocalDevVPN。环签通过 10.7.0.1 访问设备服务，隧道未开时只发提醒，不会标记续签失败。")
                .font(.caption2)
                .foregroundStyle(Color.lsSecondaryText)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
        .alert("发现新版本", isPresented: Binding(
            get: { availableRelease != nil },
            set: { if !$0 { availableRelease = nil } }
        )) {
            Button("取消", role: .cancel) { availableRelease = nil }
            Button("前往下载") {
                if let url = availableRelease?.htmlURL {
                    openURL(url)
                }
                availableRelease = nil
            }
        } message: {
            Text(availableRelease.map { "最新版 \($0.tagName)（当前 \(UpdateChecker.currentVersion)）。\($0.body.isEmpty ? "" : "\n\n\(String($0.body.prefix(300)))")" } ?? "")
        }
    }

    private func runUpdateCheck() {
        isCheckingUpdate = true
        updateMessage = nil
        Task {
            do {
                switch try await UpdateChecker.check() {
                case .upToDate(let current, let latest):
                    updateMessage = "已是最新版本（当前 \(current)，最新 Release \(latest)）"
                case .updateAvailable(_, let release):
                    availableRelease = release
                }
            } catch {
                updateMessage = error.localizedDescription
            }
            isCheckingUpdate = false
        }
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


/// 配对码输入的等待盒：pair-setup 流程在后台等待用户在设置页输入配对码。
final class PinContinuationBox: @unchecked Sendable {
    private var continuation: CheckedContinuation<String, Error>?

    func wait() async throws -> String {
        try await withCheckedThrowingContinuation { continuation in
            self.continuation = continuation
        }
    }

    func resume(returning pin: String) {
        continuation?.resume(returning: pin)
        continuation = nil
    }
}
