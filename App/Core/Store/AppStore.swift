import Foundation
import Observation

/// 已签应用记录、设置与续签日志的本地存储（App Group 容器内 JSON，主 App 与扩展均可读）。
@MainActor
@Observable
final class AppStore {
    private(set) var records: [SignedAppRecord] = []
    private(set) var events: [RenewalEvent] = []
    var settings: AppSettings = AppSettings() {
        didSet { persistSettings() }
    }

    private let recordsURL = SharedContainer.fileURL(LoopbackConstants.recordsFileName)
    private let settingsURL = SharedContainer.fileURL(LoopbackConstants.settingsFileName)
    private let eventsURL = SharedContainer.fileURL("renewal-events.json")
    private let maxEvents = 60

    init() {
        load()
        syncSharedDefaults()
    }

    func load() {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        if let data = try? Data(contentsOf: recordsURL),
           let decoded = try? decoder.decode([SignedAppRecord].self, from: data) {
            records = decoded
        }
        if let data = try? Data(contentsOf: settingsURL),
           var decoded = try? decoder.decode(AppSettings.self, from: data) {
            // 旧版默认值就是 mac-ani 地址且已落盘；新语义「填了只用一台」下
            // 不清掉会把老用户锁死在 mac-ani，清成留空走默认顺序（想用
            // mac-ani 的用户可在设置里重新填）。
            if AnisetteVault.normalizedServer(decoded.anisetteServerURL) == "https://mac-ani.jkcoxson.com" {
                decoded.anisetteServerURL = ""
            }
            settings = decoded
        }
        if let data = try? Data(contentsOf: eventsURL),
           let decoded = try? decoder.decode([RenewalEvent].self, from: data) {
            events = decoded
        }
    }

    func upsert(_ record: SignedAppRecord) {
        if let index = records.firstIndex(where: { $0.id == record.id }) {
            records[index] = record
        } else {
            records.insert(record, at: 0)
        }
        persistRecords()
    }

    func update(id: UUID, _ mutate: (inout SignedAppRecord) -> Void) {
        guard let index = records.firstIndex(where: { $0.id == id }) else { return }
        mutate(&records[index])
        persistRecords()
    }

    func remove(id: UUID) {
        records.removeAll { $0.id == id }
        persistRecords()
    }

    func appendEvent(appName: String, message: String, success: Bool) {
        events.insert(RenewalEvent(appName: appName, message: message, success: success), at: 0)
        if events.count > maxEvents { events.removeLast(events.count - maxEvents) }
        persistEvents()
    }

    var dueRecords: [SignedAppRecord] {
        records.filter { $0.autoRenew && $0.nextRenewalAt(leadHours: settings.renewalLeadHours) <= Date() }
    }

    var nextRenewalDate: Date? {
        records.filter(\.autoRenew).map { $0.nextRenewalAt(leadHours: settings.renewalLeadHours) }.min()
    }

    // MARK: - Persistence

    private func persistRecords() {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? encoder.encode(records) {
            try? data.write(to: recordsURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
    }

    private func persistSettings() {
        if let data = try? JSONEncoder().encode(settings) {
            try? data.write(to: settingsURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
        syncSharedDefaults()
    }

    /// 把需要跨模块读取的设置同步到共享 UserDefaults（AnisetteVault 直接读这里）。
    private func syncSharedDefaults() {
        SharedContainer.defaults.set(settings.anisetteServerURL, forKey: "anisette.serverURL")
        SharedContainer.defaults.set(settings.renewalLeadHours, forKey: "renewal.leadHours")
    }

    private func persistEvents() {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        if let data = try? encoder.encode(events) {
            try? data.write(to: eventsURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
    }
}
