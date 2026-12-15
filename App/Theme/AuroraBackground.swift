import SwiftUI

/// 页面底层氛围：低饱和光晕 + 系统背景，让上层玻璃材质有可折射的内容。
struct AuroraBackground: View {
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        ZStack {
            Color.lsPageBackground
            GeometryReader { geo in
                let w = geo.size.width
                let h = geo.size.height
                ZStack {
                    Circle()
                        .fill(LSTheme.teal.opacity(colorScheme == .dark ? 0.38 : 0.30))
                        .frame(width: w * 0.95, height: w * 0.95)
                        .blur(radius: 110)
                        .offset(x: -w * 0.30, y: -h * 0.34)
                    Circle()
                        .fill(LSTheme.indigo.opacity(colorScheme == .dark ? 0.42 : 0.22))
                        .frame(width: w * 1.05, height: w * 1.05)
                        .blur(radius: 120)
                        .offset(x: w * 0.34, y: -h * 0.16)
                    Circle()
                        .fill(LSTheme.mint.opacity(colorScheme == .dark ? 0.22 : 0.20))
                        .frame(width: w * 0.85, height: w * 0.85)
                        .blur(radius: 110)
                        .offset(x: -w * 0.05, y: h * 0.38)
                }
                .frame(width: w, height: h)
            }
        }
        .ignoresSafeArea()
    }
}
