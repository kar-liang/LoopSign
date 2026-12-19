import SwiftUI

struct RootView: View {
    @Environment(AppModel.self) private var model
    @Environment(LoopbackVPNManager.self) private var vpn
    @Environment(\.scenePhase) private var scenePhase
    @State private var selection: Tab = .projects

    enum Tab: Hashable {
        case projects, apps, settings
    }

    var body: some View {
        ZStack {
            AuroraBackground()

            TabView(selection: $selection) {
                ProjectsView()
                    .tabItem { Label("项目", systemImage: "shippingbox.fill") }
                    .tag(Tab.projects)

                SignedAppsView()
                    .tabItem { Label("应用", systemImage: "app.badge.checkmark") }
                    .tag(Tab.apps)

                SettingsView()
                    .tabItem { Label("设置", systemImage: "gearshape.fill") }
                    .tag(Tab.settings)
            }
            .modifier(LiquidTabBarModifier())
        }
        .task {
            await model.bootstrap()
        }
        .onChange(of: scenePhase) { _, newPhase in
            guard newPhase == .active else { return }
            Task { await model.handleForeground() }
        }
        .onChange(of: model.requestedTab) { _, newTab in
            if let newTab {
                selection = newTab
                model.requestedTab = nil
            }
        }
        .onChange(of: vpn.status) { oldValue, newValue in
            guard newValue == .connected, oldValue != .connected else { return }
            Task {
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
