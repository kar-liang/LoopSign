import SwiftUI

/// 设置页「Apple ID 账号」区：登录、双重认证、团队选择（自原签名页迁移）。
struct AccountSection: View {
    @Environment(AppleIDSession.self) private var account

    @State private var appleIDInput = ""
    @State private var passwordInput = ""
    @State private var codeInput = ""
    @State private var selectedPhoneID: Int?
    @State private var addingAccount = false
    @State private var pendingRemove: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                GlassIconBadge(systemImage: "person.crop.circle.badge.checkmark", tint: LSTheme.indigo, size: 44)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Apple ID 账号")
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

            if !account.accounts.isEmpty {
                accountList
            }
            if account.isAuthenticated && !addingAccount {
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
        .onAppear {
            if appleIDInput.isEmpty { appleIDInput = account.account }
        }
        .onChange(of: account.state) { _, newState in
            // 登录成功（含添加第二账号、重新登录已有账号）后退出添加模式；
            // 只看 isAuthenticated 时第二账号成功不会触发（本就为 true），界面会停在登录表单
            if newState == .authenticated { addingAccount = false }
        }
        .onChange(of: account.accounts.count) { oldCount, newCount in
            if newCount > oldCount { addingAccount = false }
        }
    }

    private var accountList: some View {
        VStack(spacing: 8) {
            ForEach(account.accounts) { entry in
                HStack(spacing: 10) {
                    Image(systemName: entry.appleID == account.account ? "checkmark.circle.fill" : "circle")
                        .foregroundStyle(entry.appleID == account.account ? LSTheme.mint : Color.lsSecondaryText)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(entry.appleID)
                            .font(.subheadline.weight(.medium))
                            .lineLimit(1)
                        Text(entry.appleID == account.account ? "当前账号" : "点按切换")
                            .font(.caption2)
                            .foregroundStyle(Color.lsSecondaryText)
                    }
                    Spacer()
                    Button(role: .destructive) {
                        pendingRemove = entry.appleID
                    } label: {
                        Image(systemName: "trash")
                            .frame(width: 44, height: 44)
                            .contentShape(Rectangle())
                    }
                    .font(.subheadline)
                }
                .padding(10)
                .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                .contentShape(Rectangle())
                .onTapGesture {
                    addingAccount = false
                    account.activate(appleID: entry.appleID)
                }
            }
            Button {
                addingAccount = true
                appleIDInput = ""
                passwordInput = ""
            } label: {
                Label("添加账号", systemImage: "person.badge.plus")
                    .font(.subheadline.weight(.semibold))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 10)
                    .background(LSTheme.indigo.opacity(0.10), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            }
        }
        .confirmationDialog("删除这个账号？",
                            isPresented: Binding(get: { pendingRemove != nil }, set: { if !$0 { pendingRemove = nil } }),
                            titleVisibility: .visible) {
            Button("删除账号", role: .destructive) {
                if let pendingRemove { account.removeAccount(appleID: pendingRemove) }
                pendingRemove = nil
            }
            Button("取消", role: .cancel) { pendingRemove = nil }
        } message: {
            Text("该账号的登录会话、已存密码与签名证书/私钥会被清除；用它签的应用将无法自动续签，直到重新添加并重新申请证书。")
        }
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
            if let pending = account.pendingAccount {
                Text("正在为 \(pending) 验证")
                    .font(.caption)
                    .foregroundStyle(Color.lsSecondaryText)
            }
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

            if let message = account.twoFactorError {
                Text(message)
                    .font(.caption)
                    .foregroundStyle(LSTheme.rose)
            }
        }
    }
}
