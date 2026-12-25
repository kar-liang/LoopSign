import Foundation

/// 续签策略常量。
enum RenewalPolicy {
    /// 默认提前量（小时）：保持原写死 36 小时行为不变。
    static let defaultLeadHours = 36
    /// 可选提前量（小时）：默认 36 小时，另可选到期前 1–6 天。
    static let leadOptionsHours = [36, 24, 48, 72, 96, 120, 144]
    /// 到期前多久开始续签（免费 Apple ID 描述文件 7 天有效）。
    static let leadTime: TimeInterval = TimeInterval(defaultLeadHours) * 3600

    /// 非法/旧值回退默认档。
    static func normalizedLeadHours(_ hours: Int) -> Int {
        leadOptionsHours.contains(hours) ? hours : defaultLeadHours
    }

    static func leadTime(hours: Int) -> TimeInterval {
        TimeInterval(normalizedLeadHours(hours)) * 3600
    }

    static func leadLabel(hours: Int) -> String {
        let h = normalizedLeadHours(hours)
        return h == defaultLeadHours ? "36 小时（默认）" : "\(h / 24) 天"
    }
    /// 后台最短检查间隔。
    static let checkInterval: TimeInterval = 6 * 3600
    /// 已有待续签记录时 BGAppRefresh 的 earliest 提前量（15 分钟）：
    /// 原先写死 6 小时，已到期也要等满 6 小时才可能被 refresh 唤醒，太迟。
    static let dueRefreshInterval: TimeInterval = 15 * 60

    /// BGProcessing earliest：按最近续签窗口，已到期则 1 分钟后。
    static func processingEarliest(now: Date, nextRenewalDate: Date?) -> Date {
        let next = nextRenewalDate ?? now.addingTimeInterval(checkInterval)
        return max(next, now.addingTimeInterval(60))
    }

    /// BGAppRefresh earliest：无记录保持 6 小时例行检查；窗口在 6 小时内则对齐窗口；
    /// 已到期/待续签则提前到 15 分钟后，给系统尽快唤醒的机会。
    static func refreshEarliest(now: Date, nextRenewalDate: Date?) -> Date {
        let routine = now.addingTimeInterval(checkInterval)
        guard let next = nextRenewalDate else { return routine }
        if next <= now { return now.addingTimeInterval(dueRefreshInterval) }
        return min(next, routine)
    }
    /// 免费 Apple ID 开发描述文件有效期。
    static let freeProfileLifetime: TimeInterval = 7 * 24 * 3600
    /// 剩余不足该时长时发本地提醒。
    static let reminderThreshold: TimeInterval = 24 * 3600
}

/// 一条已签应用记录。
struct SignedAppRecord: Codable, Identifiable, Hashable {
    enum Status: String, Codable {
        case active, expiringSoon, expired, failed
    }

    var id: UUID = UUID()
    var name: String
    var bundleID: String
    var version: String = ""
    var originalIPAPath: String
    var signedIPAPath: String
    var appleID: String
    var teamID: String
    var profileUUID: String
    var profileName: String
    var signedAt: Date
    var profileExpiresAt: Date
    var autoRenew: Bool = true
    var renewalCount: Int = 0
    var lastRenewalError: String? = nil
    var lastRenewalAttemptAt: Date? = nil
    /// 首次签名时用的项目签名设置，续签按同一套改包。
    var signSettings: ProjectSignSettings? = nil

    var nextRenewalAt: Date {
        nextRenewalAt(leadHours: RenewalPolicy.defaultLeadHours)
    }

    func nextRenewalAt(leadHours: Int) -> Date {
        profileExpiresAt.addingTimeInterval(-RenewalPolicy.leadTime(hours: leadHours))
    }

    var remaining: TimeInterval {
        profileExpiresAt.timeIntervalSinceNow
    }

    var status: Status {
        if remaining <= 0 { return .expired }
        if lastRenewalError != nil && remaining <= RenewalPolicy.leadTime * 1.5 { return .failed }
        if remaining <= RenewalPolicy.leadTime * 1.5 { return .expiringSoon }
        return .active
    }

    var remainingText: String {
        let r = remaining
        if r <= 0 { return "已过期" }
        let days = Int(r) / 86400
        let hours = (Int(r) % 86400) / 3600
        if days > 0 { return "剩 \(days) 天 \(hours) 小时" }
        let minutes = (Int(r) % 3600) / 60
        return "剩 \(hours) 小时 \(minutes) 分"
    }
}

/// 全局设置。
struct AppSettings: Codable, Equatable {
    var autoRenewEnabled: Bool = true
    /// 自动续签提前量（小时），可选值见 RenewalPolicy.leadOptionsHours。
    var renewalLeadHours: Int = RenewalPolicy.defaultLeadHours
    /// 回环隧道连上后立即检查一次到期情况。
    var renewOnLoopbackConnect: Bool = true
    var allowCellularRenewal: Bool = true
    /// anisette 远程服务地址；填了只用这一台，留空按默认顺序回退
    /// （LoopbackConstants.defaultAnisetteServers）。
    var anisetteServerURL: String = ""
    /// 可选：优先使用的 Team ID。
    var preferredTeamID: String = ""

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        autoRenewEnabled = try c.decodeIfPresent(Bool.self, forKey: .autoRenewEnabled) ?? true
        renewalLeadHours = RenewalPolicy.normalizedLeadHours(
            try c.decodeIfPresent(Int.self, forKey: .renewalLeadHours) ?? RenewalPolicy.defaultLeadHours)
        renewOnLoopbackConnect = try c.decodeIfPresent(Bool.self, forKey: .renewOnLoopbackConnect) ?? true
        allowCellularRenewal = try c.decodeIfPresent(Bool.self, forKey: .allowCellularRenewal) ?? true
        anisetteServerURL = try c.decodeIfPresent(String.self, forKey: .anisetteServerURL) ?? ""
        preferredTeamID = try c.decodeIfPresent(String.self, forKey: .preferredTeamID) ?? ""
    }
}

/// 续签日志条目（仅保留最近若干条）。
struct RenewalEvent: Codable, Identifiable, Hashable {
    var id: UUID = UUID()
    var date: Date = Date()
    var appName: String
    var message: String
    var success: Bool
}
