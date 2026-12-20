import SwiftUI

/// 页面底色：XMGO 式平面分组背景，不再叠彩色光晕。
/// 保留类型名，调用方无感。
struct AuroraBackground: View {
    var body: some View {
        Color.lsPageBackground
            .ignoresSafeArea()
    }
}
