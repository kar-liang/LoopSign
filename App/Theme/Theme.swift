import SwiftUI
import UIKit

/// 全局设计令牌：圆角、品牌色、间距。
enum LSTheme {
    static let cornerXL: CGFloat = 24
    static let cornerL: CGFloat = 20
    static let cornerM: CGFloat = 14

    static let teal = Color(red: 0.10, green: 0.70, blue: 0.72)
    static let indigo = Color(red: 0.30, green: 0.36, blue: 0.95)
    static let mint = Color(red: 0.22, green: 0.82, blue: 0.60)
    static let amber = Color(red: 1.00, green: 0.66, blue: 0.22)
    static let rose = Color(red: 1.00, green: 0.36, blue: 0.42)

    static let pagePadding: CGFloat = 20
    static let cardPadding: CGFloat = 18
    static let stackSpacing: CGFloat = 16
}

extension Color {
    /// 跟随系统明暗的语义背景色。
    static let lsPageBackground = Color(uiColor: .systemGroupedBackground)
    static let lsPrimaryText = Color(uiColor: .label)
    static let lsSecondaryText = Color(uiColor: .secondaryLabel)
}
