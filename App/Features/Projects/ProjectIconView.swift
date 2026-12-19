import SwiftUI
import UIKit

/// 项目/应用图标：优先显示从 IPA 提取的图标，没有时用首字母占位。
struct ProjectIconView: View {
    let iconURL: URL?
    let appName: String
    var size: CGFloat = 56

    var body: some View {
        Group {
            if let iconURL, let image = UIImage(contentsOfFile: iconURL.path) {
                Image(uiImage: image)
                    .resizable()
                    .scaledToFill()
            } else {
                ZStack {
                    LinearGradient(colors: [LSTheme.indigo, LSTheme.teal],
                                   startPoint: .topLeading, endPoint: .bottomTrailing)
                    Text(String(appName.prefix(1)).uppercased())
                        .font(.system(size: size * 0.42, weight: .bold, design: .rounded))
                        .foregroundStyle(.white)
                }
            }
        }
        .frame(width: size, height: size)
        .clipShape(RoundedRectangle(cornerRadius: size * 0.24, style: .continuous))
    }
}
