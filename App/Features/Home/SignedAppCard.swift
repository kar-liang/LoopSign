import SwiftUI

/// 已签应用卡片：到期倒计时、续签进度、自动续签开关与手动续签。
struct SignedAppCard: View {
    let record: SignedAppRecord

    @Environment(AppStore.self) private var store
    @Environment(RenewalEngine.self) private var engine
    @State private var isRenewing = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                iconView
                VStack(alignment: .leading, spacing: 2) {
                    Text(record.name)
                        .font(.headline)
                        .lineLimit(1)
                    Text(record.bundleID)
                        .font(.caption2)
                        .foregroundStyle(Color.lsSecondaryText)
                        .lineLimit(1)
                }
                Spacer()
                GlassPill(text: statusText, systemImage: statusIcon, tint: statusTint)
            }

            ProgressView(value: progressValue)
                .tint(statusTint)

            HStack {
                Text(record.remainingText)
                    .font(.caption)
                    .foregroundStyle(Color.lsSecondaryText)
                Spacer()
                Text("已续签 \(record.renewalCount) 次")
                    .font(.caption)
                    .foregroundStyle(Color.lsSecondaryText)
            }

            if let error = record.lastRenewalError {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(LSTheme.rose)
                    .lineLimit(2)
            }

            HStack(spacing: 10) {
                GlassButton(title: record.autoRenew ? "自动续签 开" : "自动续签 关",
                            systemImage: record.autoRenew ? "checkmark.circle.fill" : "circle") {
                    store.update(id: record.id) { $0.autoRenew.toggle() }
                }
                GlassButton(title: isRenewing ? "续签中…" : "立即续签",
                            systemImage: "arrow.clockwise",
                            isEnabled: !isRenewing) {
                    guard !isRenewing else { return }
                    isRenewing = true
                    Task {
                        await engine.renew(record)
                        isRenewing = false
                    }
                }
            }
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private var iconView: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(
                    LinearGradient(colors: [LSTheme.indigo.opacity(0.85), LSTheme.teal.opacity(0.85)],
                                   startPoint: .topLeading,
                                   endPoint: .bottomTrailing)
                )
            Text(String(record.name.prefix(1)))
                .font(.system(size: 20, weight: .bold, design: .rounded))
                .foregroundStyle(.white)
        }
        .frame(width: 46, height: 46)
    }

    private var progressValue: Double {
        let total = RenewalPolicy.freeProfileLifetime
        let remaining = max(0, min(record.remaining, total))
        return remaining / total
    }

    private var statusText: String {
        switch record.status {
        case .active: return "生效中"
        case .expiringSoon: return "即将到期"
        case .expired: return "已过期"
        case .failed: return "续签失败"
        }
    }

    private var statusIcon: String {
        switch record.status {
        case .active: return "checkmark.shield.fill"
        case .expiringSoon: return "clock.fill"
        case .expired: return "xmark.octagon.fill"
        case .failed: return "exclamationmark.triangle.fill"
        }
    }

    private var statusTint: Color {
        switch record.status {
        case .active: return LSTheme.mint
        case .expiringSoon: return LSTheme.amber
        case .expired, .failed: return LSTheme.rose
        }
    }
}
