import Foundation
import Observation

/// 应用级依赖容器：集中创建并持有各服务，供 SwiftUI 环境注入。
@MainActor
@Observable
final class AppModel {
    let store: AppStore
    let vpn: LoopbackVPNManager
    let pairing: PairingStore
    let anisette: AnisetteVault
    let account: AppleIDSession
    let engine: RenewalEngine
    let scheduler: RenewalScheduler
    let projectStore: ProjectStore
    let folderLibrary: FolderLibrary

    /// 外部打开 IPA（文件 App「用回环签打开」）时请求切到项目页。
    var requestedTab: RootView.Tab?

    init() {
        let store = AppStore()
        let vpn = LoopbackVPNManager()
        let pairing = PairingStore()
        let anisette = AnisetteVault()
        let account = AppleIDSession(anisette: anisette)
        let engine = RenewalEngine(store: store, account: account, vpn: vpn, pairing: pairing)
        let scheduler = RenewalScheduler(store: store, engine: engine)

        self.store = store
        self.vpn = vpn
        self.pairing = pairing
        self.anisette = anisette
        self.account = account
        self.engine = engine
        self.scheduler = scheduler
        self.projectStore = ProjectStore()
        self.folderLibrary = FolderLibrary()

        projectStore.appStore = store
        projectStore.migrateLegacyImports(store: store)
        // 图标补提取要逐个解析 IPA，放首帧后异步跑，不阻塞启动（0.2.4 审计修复）
        Task { [weak self] in await self?.projectStore.backfillMissingIcons() }
        engine.projectSettingsProvider = { [weak self] path in
            self?.projectStore.projects.first { $0.fileURL.path == path }?.signSettings
        }

        scheduler.register()
        scheduler.scheduleNext()
        AppLog.info("app", "回环签启动")
    }

    /// 首帧之后调用：探测外部隧道、加载团队列表。
    func bootstrap() async {
        await vpn.refresh()
        await account.loadTeams()
        await renewIfTunnelReady()
    }

    /// 回到前台时调用：外部隧道若已连上，立即补一轮到期续签。
    func handleForeground() async {
        await vpn.refresh()
        await renewIfTunnelReady()
        await folderLibrary.refresh()
    }

    private func renewIfTunnelReady() async {
        guard vpn.status == .connected, store.settings.renewOnLoopbackConnect else { return }
        await engine.runIfNeeded()
        scheduler.scheduleNext()
    }

    /// 处理「用回环签打开」的 IPA：导入为项目并切到项目页。
    func handleOpenURL(_ url: URL) {
        guard url.pathExtension.lowercased() == "ipa" else { return }
        requestedTab = .projects
        Task { await projectStore.importIPA(from: url, sourceKind: .openIn) }
    }
}
