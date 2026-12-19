import SwiftUI

/// 设置页「Apple ID 账号」区：登录、双重认证、团队选择（自原签名页迁移）。
struct AccountSection: View {
    @Environment(AppleIDSession.self) private var account

    @State private var appleIDInput = ""
    @State private var passwordInput = ""
    @State private var codeInput = ""
    @State private var selectedPhoneID: Int?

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
        .onAppear {
            if appleIDInput.isEmpty { appleIDInput = account.account }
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
