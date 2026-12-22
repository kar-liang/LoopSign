import Foundation
import BackgroundTasks
import UserNotifications

/// 后台调度：注册 BGProcessing / BGAppRefresh 任务，按最近到期时间安排下一次唤醒，
/// 并在剩余不足 24 小时时发本地提醒（同一应用 12 小时内只提醒一次）。
/// 续签需要回环隧道（WireGuard + 内置应答器，或 LocalDevVPN 等外部隧道）：
/// 隧道未就绪时只提醒，不标记续签失败。
@MainActor
final class RenewalScheduler {
    private let store: AppStore
    private let engine: RenewalEngine
    private var registered = false
    private let notifyStampKey = "renewal.lastNotify."

    init(store: AppStore, engine: RenewalEngine) {
        self.store = store
        self.engine = engine
    }

    /// 必须在 App 启动完成前调用（SwiftUI App.init 内）。
    func register() {
        guard !registered else { return }
        registered = true

        BGTaskScheduler.shared.register(forTaskWithIdentifier: LoopbackConstants.renewalTaskID, using: nil) { [weak self] task in
            guard let processing = task as? BGProcessingTask else {
                task.setTaskCompleted(success: false)
                return
            }
            Task { @MainActor in await self?.run(processing) }
        }

        BGTaskScheduler.shared.register(forTaskWithIdentifier: LoopbackConstants.refreshTaskID, using: nil) { [weak self] task in
            guard let refresh = task as? BGAppRefreshTask else {
                task.setTaskCompleted(success: false)
                return
            }
            Task { @MainActor in await self?.runRefresh(refresh) }
        }

        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) { _, _ in }
    }

    /// 安排下一次后台唤醒：有到期记录时按最近到期时间，否则 6 小时后做例行检查。
    func scheduleNext() {
        let now = Date()
        let next = store.nextRenewalDate ?? now.addingTimeInterval(RenewalPolicy.checkInterval)
        let earliest = max(next, now.addingTimeInterval(60))

        let processing = BGProcessingTaskRequest(identifier: LoopbackConstants.renewalTaskID)
        processing.requiresNetworkConnectivity = true
        processing.requiresExternalPower = false
        processing.earliestBeginDate = earliest
        try? BGTaskScheduler.shared.submit(processing)

        let refresh = BGAppRefreshTaskRequest(identifier: LoopbackConstants.refreshTaskID)
        refresh.earliestBeginDate = max(now.addingTimeInterval(RenewalPolicy.checkInterval), now.addingTimeInterval(60))
        try? BGTaskScheduler.shared.submit(refresh)
    }

    // MARK: - Task handlers

    private func run(_ task: BGProcessingTask) async {
        await run(task: task)
    }

    private func runRefresh(_ task: BGAppRefreshTask) async {
        await run(task: task)
    }

    private func run(task: BGTask) async {
        let gate = TaskCompletionGate()
        scheduleNext()
        let work = Task { @MainActor in
            await engine.runIfNeeded()
            await notifyExpiringSoon()
        }
        task.expirationHandler = {
            work.cancel()
            gate.finish(task, success: false)
        }
        await work.value
        gate.finish(task, success: !work.isCancelled)
    }

    // MARK: - Local notifications

    private func notifyExpiringSoon() async {
        let center = UNUserNotificationCenter.current()
        let now = Date()
        for record in store.records where record.remaining > 0 && record.remaining < RenewalPolicy.reminderThreshold {
            let stampKey = notifyStampKey + record.id.uuidString
            if let last = SharedContainer.defaults.object(forKey: stampKey) as? Date,
               now.timeIntervalSince(last) < 12 * 3600 {
                continue
            }
            let content = UNMutableNotificationContent()
            content.title = "\(record.name) 即将到期"
            var body = "\(record.remainingText)。"
            if let error = record.lastRenewalError {
                body += "上次续签失败：\(error)"
            } else {
                body += "打开 WireGuard 的 Loopback 隧道并打开环签即可自动续签（或连接 LocalDevVPN）。"
            }
            content.body = body
            content.sound = .default
            let request = UNNotificationRequest(identifier: "loopsign.expiry.\(record.id.uuidString)",
                                                content: content,
                                                trigger: nil)
            do {
                try await center.add(request)
                SharedContainer.defaults.set(now, forKey: stampKey)
            } catch {
                AppLog.warn("renewal", "到期提醒发送失败：\(error.localizedDescription)")
            }
        }
    }
}

/// 保证 BGTask 只完成一次（超时回调与正常完成可能竞争）。
private final class TaskCompletionGate: @unchecked Sendable {
    private let lock = NSLock()
    private var completed = false

    func finish(_ task: BGTask, success: Bool) {
        lock.lock()
        defer { lock.unlock() }
        guard !completed else { return }
        completed = true
        task.setTaskCompleted(success: success)
    }
}
