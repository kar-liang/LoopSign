import Foundation
import BackgroundTasks
import UserNotifications

/// 后台调度：注册 BGProcessing / BGAppRefresh 任务，按最近到期时间安排下一次唤醒，
/// 并在剩余不足 24 小时时发本地提醒（同一应用 12 小时内只提醒一次）。
/// 续签需要回环隧道（内置回环或 LocalDevVPN）：隧道未就绪时只提醒，不标记续签失败。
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

    /// 安排下一次后台唤醒：processing 按最近续签窗口（已到期 1 分钟后），
    /// refresh 已到期提前到 15 分钟、无记录保持 6 小时例行检查。
    /// submit 结果与 pending 记录都落日志，区分「没提交上」与「系统没给时间」。
    func scheduleNext() {
        let now = Date()
        let next = store.nextRenewalDate
        logPreviousPending(now: now)

        let processing = BGProcessingTaskRequest(identifier: LoopbackConstants.renewalTaskID)
        processing.requiresNetworkConnectivity = true
        processing.requiresExternalPower = false
        processing.earliestBeginDate = RenewalPolicy.processingEarliest(now: now, nextRenewalDate: next)
        submit(processing, now: now)

        let refresh = BGAppRefreshTaskRequest(identifier: LoopbackConstants.refreshTaskID)
        refresh.earliestBeginDate = RenewalPolicy.refreshEarliest(now: now, nextRenewalDate: next)
        submit(refresh, now: now)

        BGTaskScheduler.shared.getPendingTaskRequests { requests in
            let summary = requests.map { "\($0.identifier) earliest=\($0.earliestBeginDate.map(Self.stamp) ?? "nil")" }
                .joined(separator: "; ")
            AppLog.info("renewal", "系统 pending 后台任务（\(requests.count)）：\(summary.isEmpty ? "无" : summary)")
        }
    }

    private func submit(_ request: BGTaskRequest, now: Date) {
        let earliest = request.earliestBeginDate ?? now
        do {
            try BGTaskScheduler.shared.submit(request)
            SharedContainer.defaults.set(
                ["earliest": earliest.timeIntervalSince1970,
                 "submittedAt": now.timeIntervalSince1970],
                forKey: pendingKey(request.identifier))
            AppLog.info("renewal", "后台任务已提交 \(request.identifier) earliest=\(Self.stamp(earliest))")
        } catch {
            let nsError = error as NSError
            SharedContainer.defaults.removeObject(forKey: pendingKey(request.identifier))
            AppLog.error("renewal", "后台任务提交失败 \(request.identifier) earliest=\(Self.stamp(earliest)) "
                + "domain=\(nsError.domain) code=\(nsError.code) \(nsError.localizedDescription)")
        }
    }

    /// 上次提交的 pending 若 earliest 已过仍未被唤醒，说明是系统没给时间而非没提交。
    private func logPreviousPending(now: Date) {
        for identifier in [LoopbackConstants.renewalTaskID, LoopbackConstants.refreshTaskID] {
            guard let pending = SharedContainer.defaults.dictionary(forKey: pendingKey(identifier)),
                  let earliestStamp = pending["earliest"] as? TimeInterval,
                  let submittedStamp = pending["submittedAt"] as? TimeInterval else { continue }
            let earliest = Date(timeIntervalSince1970: earliestStamp)
            let submittedAt = Date(timeIntervalSince1970: submittedStamp)
            if earliest <= now {
                AppLog.warn("renewal", "上次后台任务 \(identifier) 已提交（\(Self.stamp(submittedAt))，"
                    + "earliest=\(Self.stamp(earliest))）但 earliest 已过仍未唤醒：系统未给时间")
            }
        }
    }

    private func pendingKey(_ identifier: String) -> String {
        "renewal.pending." + identifier
    }

    private nonisolated static func stamp(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "MM-dd HH:mm:ss"
        return formatter.string(from: date)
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
                body += "打开环签开启内置回环（或连接 LocalDevVPN）即可自动续签。"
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
