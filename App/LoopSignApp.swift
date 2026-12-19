import SwiftUI

@main
struct LoopSignApp: App {
    @State private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(model)
                .environment(model.store)
                .environment(model.projectStore)
                .environment(model.vpn)
                .environment(model.pairing)
                .environment(model.account)
                .environment(model.engine)
                .environment(model.anisette)
                .onOpenURL { url in
                    model.handleOpenURL(url)
                }
        }
    }
}
