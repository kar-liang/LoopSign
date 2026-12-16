import SwiftUI
import UniformTypeIdentifiers

struct SignView: View {
    @Environment(AppModel.self) private var model
    @Environment(AppleIDSession.self) private var account
    @Environment(RenewalEngine.self) private var engine
    @Environment(AppStore.self) private var store
    @Environment(LoopbackVPNManager.self) private var vpn
    @Environment(PairingStore.self) private var pairing

    @State private var appleIDInput = ""
    @State private var passwordInput = ""
    @State private var codeInput = ""
    @State private var showImporter = false
    @State private var showFolderPicker = false
    @State private var selectedPhoneID: Int?

    private var viewModel: SignViewModel { model.signViewModel }
    private var folderLibrary: FolderLibrary { model.folderLibrary }

    var body: some View {
        ScrollView {
            VStack(spacing: LSTheme.stackSpacing) {
                header
                appleIDCard
                ipaCard
                folderCard
                progressCard
                resultCard
            }
            .padding(.horizontal, LSTheme.pagePadding)
            .padding(.top, 8)
            .padding(.bottom, 120)
        }
        .scrollIndicators(.hidden)
        .onAppear {
            if appleIDInput.isEmpty { appleIDInput = account.account }
            Task {
                await vpn.refresh()
                await folderLibrary.refresh()
            }
        }
    }

    private var importTypes: [UTType] {
        var types: [UTType] = [.archive, .data]
        if let ipa = UTType(filenameExtension: "ipa") { types.insert(ipa, at: 0) }
        return types
    }

    // MARK: - Header

    private var header: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("ID 签")
                    .font(.system(size: 32, weight: .bold, design: .rounded))
                Text("Apple ID 免费签名 · 无需证书文件")
                    .font(.subheadline)
                    .foregroundStyle(Color.lsSecondaryText)
            }
            Spacer()
        }
        .padding(.top, 6)
    }

    // MARK: - Apple ID

    private var appleIDCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                GlassIconBadge(systemImage: "person.crop.circle.badge.checkmark", tint: LSTheme.indigo, size: 44)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Apple ID")
                        .font(.headline)
                    Text(account.isAuthenticated ? "已登录，可用于签名与自动续签" : "登录后自动申请开发证书与描述文件")
                        .font(.caption)
                        .foregroundStyle(Color.lsSecondaryText)
                }
                Spacer()
                if account.isAuthenticated {
                    GlassPill(text: "已登录", systemImage: "checkmark.circle.fill", tint: LSTheme.mint)
                }
            }

            if account.isAuthenticated {
                signedInContent
            } else {
                switch account.state {
                case .twoFactor(let challenge):
                    twoFactorContent(challenge)
                default:
                    loginForm
                }
            }
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private var loginForm: some View {
        VStack(spacing: 10) {
            TextField("Apple ID 邮箱", text: $appleIDInput)
                .textContentType(.username)
                .keyboardType(.emailAddress)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .padding(12)
                .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 14, style: .continuous))

            SecureField("密码", text: $passwordInput)
                .textContentType(.password)
                .padding(12)
                .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 14, style: .continuous))

            GlassProminentButton(title: "登录 Apple ID",
                                 systemImage: "key.fill",
                                 tint: LSTheme.indigo,
                                 isLoading: account.isBusy) {
                let id = appleIDInput
                let pwd = passwordInput
                passwordInput = ""
                Task { await account.login(appleID: id, password: pwd) }
            }

            if case .failed(let message) = account.state {
                Text(message)
                    .font(.caption)
                    .foregroundStyle(LSTheme.rose)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

            Text("凭据仅保存在本机钥匙串（仅本机可读），用于后台静默续签。")
                .font(.caption2)
                .foregroundStyle(Color.lsSecondaryText)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var signedInContent: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(account.account)
                        .font(.subheadline.weight(.semibold))
                    teamStatus
                }
                Spacer()
                GlassButton(title: "退出", systemImage: "rectangle.portrait.and.arrow.right") {
                    account.signOut()
                }
            }
            if account.teams.count > 1 {
                Picker("开发团队", selection: Binding(get: { account.selectedTeamID }, set: { account.selectedTeamID = $0 })) {
                    ForEach(account.teams, id: \.teamID) { team in
                        Text(team.name).tag(team.teamID)
                    }
                }
                .pickerStyle(.menu)
            }
        }
    }

    @ViewBuilder
    private var teamStatus: some View {
        switch account.teamLoadState {
        case .idle, .loading:
            HStack(spacing: 6) {
                ProgressView().controlSize(.small)
                Text("正在读取开发团队…")
            }
            .font(.caption)
            .foregroundStyle(Color.lsSecondaryText)
        case .loaded:
            if let team = account.selectedTeam {
                Text("团队：\(team.name)（\(team.teamID)）")
                    .font(.caption)
                    .foregroundStyle(Color.lsSecondaryText)
            }
        case .empty:
            VStack(alignment: .leading, spacing: 6) {
                Text("没有读取到可用的开发团队。")
                    .font(.caption)
                    .foregroundStyle(Color.lsSecondaryText)
                GlassButton(title: "重试读取", systemImage: "arrow.clockwise") {
                    Task { await account.loadTeams() }
                }
            }
        case .failed(let message):
            VStack(alignment: .leading, spacing: 6) {
                Text("开发团队读取失败：\(message)")
                    .font(.caption)
                    .foregroundStyle(LSTheme.rose)
                    .fixedSize(horizontal: false, vertical: true)
                GlassButton(title: "重试读取", systemImage: "arrow.clockwise") {
                    Task { await account.loadTeams() }
                }
            }
        }
    }

    private func twoFactorContent(_ challenge: TwoFactorChallenge) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("双重认证")
                .font(.subheadline.weight(.semibold))
            Text("选择验证方式并输入六位验证码。")
                .font(.caption)
                .foregroundStyle(Color.lsSecondaryText)

            if challenge.canUseTrustedDevice {
                GlassButton(title: "发送到受信任设备", systemImage: "iphone.gen3.radiowaves.left.and.right") {
                    Task { await account.requestTrustedDevicePush() }
                }
            }

            ForEach(challenge.trustedPhoneNumbers, id: \.id) { phone in
                GlassButton(title: "短信验证：\(phone.number)", systemImage: "message.fill") {
                    selectedPhoneID = phone.id
                    Task { await account.requestSMS(phoneID: phone.id) }
                }
            }

            TextField("六位验证码", text: $codeInput)
                .keyboardType(.numberPad)
                .textContentType(.oneTimeCode)
                .padding(12)
                .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 14, style: .continuous))

            HStack(spacing: 10) {
                GlassProminentButton(title: "提交验证码", systemImage: "checkmark.seal.fill", tint: LSTheme.indigo) {
                    let code = codeInput
                    codeInput = ""
                    let phoneID = selectedPhoneID
                    Task {
                        if let phoneID {
                            await account.submitSMSCode(code, phoneID: phoneID)
                        } else {
                            await account.submitTrustedDeviceCode(code)
                        }
                    }
                }
                GlassButton(title: "取消") {
                    selectedPhoneID = nil
                    codeInput = ""
                    account.cancelTwoFactor()
                }
            }

            if case .failed(let message) = account.state {
                Text(message)
                    .font(.caption)
                    .foregroundStyle(LSTheme.rose)
            }
        }
    }

    // MARK: - IPA

    private var ipaCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                GlassIconBadge(systemImage: "shippingbox.fill", tint: LSTheme.teal, size: 44)
                VStack(alignment: .leading, spacing: 2) {
                    Text("安装包")
                        .font(.headline)
                    Text("选择要签名的 IPA 文件")
                        .font(.caption)
                        .foregroundStyle(Color.lsSecondaryText)
                }
                Spacer()
            }

            if let metadata = viewModel.metadata {
                VStack(alignment: .leading, spacing: 6) {
                    Text(metadata.appName)
                        .font(.subheadline.weight(.semibold))
                    infoLine("Bundle ID", metadata.bundleID)
                    infoLine("版本", "\(metadata.version) (\(metadata.buildNumber))")
                    if !metadata.minimumOS.isEmpty {
                        infoLine("最低系统", "iOS \(metadata.minimumOS)")
                    }
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            }

            if let error = viewModel.importError {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(LSTheme.rose)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if viewModel.isImporting {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("正在复制并读取 IPA…")
                        .font(.caption)
                        .foregroundStyle(Color.lsSecondaryText)
                }
            }

            HStack(spacing: 10) {
                GlassButton(title: viewModel.metadata == nil ? "选择 IPA" : "更换 IPA",
                            systemImage: "folder.badge.plus",
                            isEnabled: !viewModel.isImporting) {
                    viewModel.importError = nil
                    showImporter = true
                }
                .fileImporter(isPresented: $showImporter,
                              allowedContentTypes: importTypes,
                              allowsMultipleSelection: false) { result in
                    switch result {
                    case .success(let urls):
                        guard let url = urls.first else {
                            viewModel.importError = "文件选择器没有返回所选文件，请再选一次。"
                            return
                        }
                        Task { await viewModel.pickIPA(url: url) }
                    case .failure(let error):
                        let nsError = error as NSError
                        if nsError.domain == NSCocoaErrorDomain && nsError.code == NSUserCancelledError { return }
                        viewModel.importError = error.localizedDescription
                    }
                }
                if viewModel.metadata != nil {
                    GlassButton(title: "清除", systemImage: "trash") {
                        viewModel.clearIPA()
                    }
                }
            }

            GlassProminentButton(title: "开始 ID 签（签名并安装）",
                                 systemImage: "signature",
                                 tint: LSTheme.teal,
                                 isLoading: engine.isRunning,
                                 isEnabled: canStartSign) {
                Task { await viewModel.startSign(account: account, engine: engine, store: store) }
            }

            if !canStartSign && !engine.isRunning {
                Text(readinessHint)
                    .font(.caption2)
                    .foregroundStyle(Color.lsSecondaryText)
            }
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private var canStartSign: Bool {
        account.isAuthenticated && viewModel.metadata != nil && vpn.status == .connected && pairing.hasPairing && !engine.isRunning
    }

    private var readinessHint: String {
        if !account.isAuthenticated { return "请先登录 Apple ID。" }
        if viewModel.metadata == nil { return "请选择要签名的 IPA。" }
        if vpn.status != .connected { return "请先连接 LocalDevVPN（或 StosVPN），再到「隧道」页检测。" }
        if !pairing.hasPairing { return "请先在「设置」中导入本机配对文件。" }
        return ""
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


    // MARK: - 文件夹导入

    private var folderCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                GlassIconBadge(systemImage: "folder.fill", tint: LSTheme.indigo, size: 44)
                VStack(alignment: .leading, spacing: 2) {
                    Text("文件夹导入")
                        .font(.headline)
                    Text(folderLibrary.folderName.map { "已选文件夹：\($0)" } ?? "选一个系统文件夹，里面的 IPA 直接点选签名")
                        .font(.caption)
                        .foregroundStyle(Color.lsSecondaryText)
                }
                Spacer()
            }

            if let error = folderLibrary.lastError {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(LSTheme.rose)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if folderLibrary.hasFolder {
                if folderLibrary.isLoading {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("正在扫描文件夹…")
                            .font(.caption)
                            .foregroundStyle(Color.lsSecondaryText)
                    }
                } else if folderLibrary.entries.isEmpty {
                    Text("文件夹里还没有 IPA。把安装包放进去后点刷新。")
                        .font(.caption)
                        .foregroundStyle(Color.lsSecondaryText)
                } else {
                    VStack(spacing: 8) {
                        ForEach(folderLibrary.entries) { entry in
                            Button {
                                Task { await viewModel.pickIPA(url: entry.url) }
                            } label: {
                                HStack(spacing: 10) {
                                    Image(systemName: "shippingbox.fill")
                                        .foregroundStyle(LSTheme.teal)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(entry.name)
                                            .font(.footnote.weight(.medium))
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                        Text(entry.sizeText + (entry.modifiedAt.map { " · " + HomeView.timeText($0) } ?? ""))
                                            .font(.caption2)
                                            .foregroundStyle(Color.lsSecondaryText)
                                    }
                                    Spacer()
                                    Image(systemName: "chevron.right")
                                        .font(.caption)
                                        .foregroundStyle(Color.lsSecondaryText)
                                }
                                .padding(10)
                                .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            }

            HStack(spacing: 10) {
                GlassButton(title: folderLibrary.hasFolder ? "更换文件夹" : "选择文件夹",
                            systemImage: "folder.badge.plus") {
                    showFolderPicker = true
                }
                .fileImporter(isPresented: $showFolderPicker,
                              allowedContentTypes: [.folder],
                              allowsMultipleSelection: false) { result in
                    switch result {
                    case .success(let urls):
                        guard let url = urls.first else { return }
                        Task { await folderLibrary.pickFolder(url: url) }
                    case .failure(let error):
                        let nsError = error as NSError
                        if nsError.domain == NSCocoaErrorDomain && nsError.code == NSUserCancelledError { return }
                        viewModel.importError = error.localizedDescription
                    }
                }
                if folderLibrary.hasFolder {
                    GlassButton(title: "刷新", systemImage: "arrow.clockwise", isEnabled: !folderLibrary.isLoading) {
                        Task { await folderLibrary.refresh() }
                    }
                    GlassButton(title: "移除", systemImage: "trash") {
                        folderLibrary.removeFolder()
                    }
                }
            }

            Text("也可以在「文件」App 里点 IPA，选「用回环签打开」直接导入。")
                .font(.caption2)
                .foregroundStyle(Color.lsSecondaryText)
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    // MARK: - Progress

    @ViewBuilder
    private var progressCard: some View {
        if let progress = engine.progress {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    if engine.isRunning {
                        ProgressView().controlSize(.small)
                    } else {
                        Image(systemName: progress.phase == .finished ? "checkmark.circle.fill" : "info.circle.fill")
                            .foregroundStyle(progress.phase == .finished ? LSTheme.mint : LSTheme.teal)
                    }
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
        if let message = viewModel.resultMessage {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: viewModel.resultSuccess ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                    .foregroundStyle(viewModel.resultSuccess ? LSTheme.mint : LSTheme.rose)
                Text(message)
                    .font(.footnote)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
            }
            .padding(LSTheme.cardPadding)
            .glassCard(cornerRadius: LSTheme.cornerL, tint: (viewModel.resultSuccess ? LSTheme.mint : LSTheme.rose).opacity(0.12))
        }
    }
}
