import Foundation

/// 续签策略常量。
enum RenewalPolicy {
    /// 到期前多久开始续签（免费 Apple ID 描述文件 7 天有效）。
    static let leadTime: TimeInterval = 36 * 3600
    /// 后台最短检查间隔。
    static let checkInterval: TimeInterval = 6 * 3600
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
        profileExpiresAt.addingTimeInterval(-RenewalPolicy.leadTime)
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
    /// 回环隧道连上后立即检查一次到期情况。
    var renewOnLoopbackConnect: Bool = true
    var allowCellularRenewal: Bool = true
    /// anisette 远程服务地址；留空使用 LoopbackConstants.defaultAnisetteServer。
    var anisetteServerURL: String = LoopbackConstants.defaultAnisetteServer
    /// 可选：优先使用的 Team ID。
    var preferredTeamID: String = ""
}

/// 续签日志条目（仅保留最近若干条）。
struct RenewalEvent: Codable, Identifiable, Hashable {
    var id: UUID = UUID()
    var date: Date = Date()
    var appName: String
    var message: String
    var success: Bool
}
