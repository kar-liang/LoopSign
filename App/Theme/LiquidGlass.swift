import SwiftUI

// MARK: - 液态玻璃卡片

/// iOS 26+ 使用原生 Liquid Glass（`glassEffect`）；低版本回退到超薄材质 + 高光描边 + 柔和投影，
/// 保持同一套视觉语言，调用方不需要写任何版本判断。
struct GlassCardModifier: ViewModifier {
    var cornerRadius: CGFloat = LSTheme.cornerL
    var tint: Color? = nil
    var interactive: Bool = false

    func body(content: Content) -> some View {
        if #available(iOS 26.0, *) {
            let glass: Glass = interactive
                ? .regular.tint(tint).interactive()
                : .regular.tint(tint)
            content.glassEffect(glass, in: RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
        } else {
            content
                .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                        .strokeBorder(
                            LinearGradient(colors: [.white.opacity(0.50), .white.opacity(0.06)],
                                           startPoint: .topLeading,
                                           endPoint: .bottomTrailing),
                            lineWidth: 0.8
                        )
                )
                .shadow(color: .black.opacity(0.10), radius: 18, x: 0, y: 8)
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

/// 主操作按钮：iOS 26 用 `.glassProminent`，低版本用 `.borderedProminent` 胶囊。
struct GlassProminentButton: View {
    let title: String
    var systemImage: String? = nil
    var tint: Color? = nil
    var isLoading: Bool = false
    var isEnabled: Bool = true
    let action: () -> Void

    var body: some View {
        Group {
            if #available(iOS 26.0, *) {
                Button(action: action) { label }
                    .buttonStyle(.glassProminent)
                    .tint(tint)
                    .disabled(!isEnabled || isLoading)
            } else {
                Button(action: action) { label }
                    .buttonStyle(.borderedProminent)
                    .buttonBorderShape(.capsule)
                    .tint(tint ?? .accentColor)
                    .disabled(!isEnabled || isLoading)
            }
        }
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

/// 次级操作按钮：iOS 26 用 `.glass`，低版本用 `.bordered` 胶囊。
struct GlassButton: View {
    let title: String
    var systemImage: String? = nil
    var isEnabled: Bool = true
    let action: () -> Void

    var body: some View {
        Group {
            if #available(iOS 26.0, *) {
                Button(action: action) { label }
                    .buttonStyle(.glass)
                    .disabled(!isEnabled)
            } else {
                Button(action: action) { label }
                    .buttonStyle(.bordered)
                    .buttonBorderShape(.capsule)
                    .disabled(!isEnabled)
            }
        }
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
        if #available(iOS 26.0, *) {
            content.glassEffect(.regular.tint(tint.opacity(0.22)), in: Capsule())
        } else {
            content
                .background(tint.opacity(0.14), in: Capsule())
                .overlay(Capsule().strokeBorder(tint.opacity(0.28), lineWidth: 0.6))
        }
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
