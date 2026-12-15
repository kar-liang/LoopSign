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

        scheduler.register()
        scheduler.scheduleNext()
    }

    /// 首帧之后调用：刷新 VPN 状态、加载团队列表。
    func bootstrap() async {
        await vpn.refresh()
        await account.loadTeams()
    }
}
