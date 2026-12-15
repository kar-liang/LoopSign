import SwiftUI

struct RootView: View {
    @Environment(AppModel.self) private var model
    @Environment(LoopbackVPNManager.self) private var vpn
    @State private var selection: Tab = .home

    enum Tab: Hashable {
        case home, loop, sign, settings
    }

    var body: some View {
        ZStack {
            AuroraBackground()

            TabView(selection: $selection) {
                HomeView(selection: $selection)
                    .tabItem { Label("首页", systemImage: "house.fill") }
                    .tag(Tab.home)

                LoopView()
                    .tabItem { Label("回环", systemImage: "dot.radiowaves.left.and.right") }
                    .tag(Tab.loop)

                SignView()
                    .tabItem { Label("签名", systemImage: "signature") }
                    .tag(Tab.sign)

                SettingsView()
                    .tabItem { Label("设置", systemImage: "gearshape.fill") }
                    .tag(Tab.settings)
            }
            .modifier(LiquidTabBarModifier())
        }
        .task {
            await model.bootstrap()
        }
        .onChange(of: vpn.status) { oldValue, newValue in
            guard newValue == .connected, oldValue != .connected else { return }
            Task {
                await vpn.fetchStats()
                if model.store.settings.renewOnLoopbackConnect {
                    await model.engine.runIfNeeded()
                    model.scheduler.scheduleNext()
                }
            }
        }
    }
}

/// iOS 26 的液态玻璃标签栏在滚动时自动收起；低版本保持系统默认。
private struct LiquidTabBarModifier: ViewModifier {
    func body(content: Content) -> some View {
        if #available(iOS 26.0, *) {
            content.tabBarMinimizeBehavior(.onScrollDown)
        } else {
            content
        }
    }
}
