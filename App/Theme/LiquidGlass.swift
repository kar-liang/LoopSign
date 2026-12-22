import SwiftUI

// MARK: - 实底卡片（XMGO 风格）

/// XMGO 式实底卡片：secondarySystemGroupedBackground 填充 + 发丝描边，
/// 不用玻璃/模糊。类型名沿用旧名，调用方无感。
struct GlassCardModifier: ViewModifier {
    var cornerRadius: CGFloat = LSTheme.cornerL
    var tint: Color? = nil
    var interactive: Bool = false

    func body(content: Content) -> some View {
        content
            .background(
                Color(uiColor: .secondarySystemGroupedBackground),
                in: RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
            )
            // 调用方传入的 tint 已带透明度（如 teal.opacity(0.14)），直接叠加，
            // 不要再 opacity 一次，否则双重透明会把着色洗到几乎不可见。
            .overlay {
                // tint 只是着色层，绝不能挡住卡片内按钮的点击。
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(tint ?? Color.clear)
                    .allowsHitTesting(false)
            }
            .overlay {
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(Color(uiColor: .separator).opacity(0.35), lineWidth: 0.5)
                    .allowsHitTesting(false)
            }
    }
}

extension View {
    /// 液态玻璃卡片容器。
    func glassCard(cornerRadius: CGFloat = LSTheme.cornerL, tint: Color? = nil, interactive: Bool = false) -> some View {
        modifier(GlassCardModifier(cornerRadius: cornerRadius, tint: tint, interactive: interactive))
    }
}

// MARK: - 按钮

/// 主操作按钮：实色强调胶囊（XMGO 风格），全版本一致。
struct GlassProminentButton: View {
    let title: String
    var systemImage: String? = nil
    var tint: Color? = nil
    var isLoading: Bool = false
    var isEnabled: Bool = true
    let action: () -> Void

    var body: some View {
        Button(action: action) { label }
            .buttonStyle(.borderedProminent)
            .buttonBorderShape(.capsule)
            .tint(tint ?? LSTheme.teal)
            .disabled(!isEnabled || isLoading)
    }

    private var label: some View {
        HStack(spacing: 8) {
            if isLoading {
                ProgressView().controlSize(.small)
            } else if let systemImage {
                Image(systemName: systemImage)
            }
            Text(title).fontWeight(.semibold)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 14)
        .padding(.horizontal, 10)
    }
}

/// 次级操作按钮：浅色填充胶囊（XMGO 风格）。
struct GlassButton: View {
    let title: String
    var systemImage: String? = nil
    var isEnabled: Bool = true
    let action: () -> Void

    var body: some View {
        Button(action: action) { label }
            .buttonStyle(.bordered)
            .buttonBorderShape(.capsule)
            .tint(LSTheme.teal)
            .disabled(!isEnabled)
    }

    private var label: some View {
        HStack(spacing: 6) {
            if let systemImage { Image(systemName: systemImage) }
            Text(title).fontWeight(.medium)
        }
        .padding(.vertical, 10)
        .padding(.horizontal, 12)
    }
}

// MARK: - 状态胶囊

struct GlassPill: View {
    let text: String
    var systemImage: String? = nil
    var tint: Color = LSTheme.teal

    var body: some View {
        HStack(spacing: 5) {
            if let systemImage {
                Image(systemName: systemImage).font(.caption.weight(.semibold))
            }
            Text(text).font(.caption.weight(.semibold)).lineLimit(1).fixedSize(horizontal: true, vertical: false)
        }
        .foregroundStyle(tint)
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .modifier(PillBackground(tint: tint))
    }
}

private struct PillBackground: ViewModifier {
    var tint: Color

    func body(content: Content) -> some View {
        content
            .background(tint.opacity(0.14), in: Capsule())
            .overlay(Capsule().strokeBorder(tint.opacity(0.28), lineWidth: 0.6))
    }
}

// MARK: - 图标徽章

struct GlassIconBadge: View {
    let systemImage: String
    var tint: Color = LSTheme.teal
    var size: CGFloat = 44

    var body: some View {
        Image(systemName: systemImage)
            .font(.system(size: size * 0.42, weight: .semibold))
            .foregroundStyle(tint)
            .frame(width: size, height: size)
            .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: size * 0.32, style: .continuous))
    }
}

// MARK: - 分组标题

struct GlassSectionHeader: View {
    let title: String
    var subtitle: String? = nil

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
                .font(.headline)
                .foregroundStyle(Color.lsPrimaryText)
            if let subtitle {
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(Color.lsSecondaryText)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 4)
    }
}
