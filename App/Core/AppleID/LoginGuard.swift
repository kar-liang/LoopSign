import Foundation

/// 登录失败分类：决定熔断时长与是否删除已存密码。
enum AuthFailureKind: Equatable {
    /// 密码/anisette 被拒（错误码 -22406 / -20101 等）：累计 2 次暂停 15 分钟。
    case rejection
    /// 账号被锁或限流：立即暂停 1 小时，并删除已存密码（密码可能已变更）。
    case locked
    /// Apple 服务繁忙（HTTP 503 / 429）：暂停 10 分钟。
    case busy
    /// 静默重登需要交互式双重认证：只暂停静默尝试 1 小时，手动登录不受影响。
    case needsInteractive
    /// 其他失败（网络、协议）：不计数。
    case other
}

/// 登录熔断状态（纯逻辑，可单测）。持久化由 AppleIDSession 负责。
struct LoginGuard: Codable, Equatable {
    init() {}

    private(set) var rejections: Int = 0
    private(set) var pausedUntil: Date?
    private(set) var pauseReason: String?

    static let rejectionLimit = 2
    static let rejectionPause: TimeInterval = 15 * 60
    static let lockedPause: TimeInterval = 60 * 60
    static let busyPause: TimeInterval = 10 * 60
    static let interactivePause: TimeInterval = 60 * 60

    /// 是否允许发起一次登录尝试。`manual` 为用户在界面上主动点登录。
    func canAttempt(manual: Bool, now: Date = Date()) -> Bool {
        guard let pausedUntil, pausedUntil > now else { return true }
        if manual && pauseReason == AuthFailureKind.needsInteractive.storageKey {
            return true
        }
        return false
    }

    func remainingPause(now: Date = Date()) -> TimeInterval {
        guard let pausedUntil else { return 0 }
        return max(0, pausedUntil.timeIntervalSince(now))
    }

    mutating func recordSuccess() {
        rejections = 0
        pausedUntil = nil
        pauseReason = nil
    }

    mutating func recordFailure(_ kind: AuthFailureKind, now: Date = Date()) {
        switch kind {
        case .rejection:
            rejections += 1
            if rejections >= Self.rejectionLimit {
                pausedUntil = now.addingTimeInterval(Self.rejectionPause)
                pauseReason = kind.storageKey
            }
        case .locked:
            pausedUntil = now.addingTimeInterval(Self.lockedPause)
            pauseReason = kind.storageKey
        case .busy:
            pausedUntil = now.addingTimeInterval(Self.busyPause)
            pauseReason = kind.storageKey
        case .needsInteractive:
            pausedUntil = now.addingTimeInterval(Self.interactivePause)
            pauseReason = kind.storageKey
        case .other:
            break
        }
    }

    /// 暂停到期后清理过期状态（计数保留：下一次拒绝立即再暂停）。
    mutating func pruneExpiredPause(now: Date = Date()) {
        if let pausedUntil, pausedUntil <= now {
            self.pausedUntil = nil
            pauseReason = nil
        }
    }
}

/// 按账号隔离的熔断状态集合（纯逻辑，可单测）：每个 Apple ID 一份 LoginGuard，
/// 账号 A 的失败暂停不连带账号 B。持久化由 AppleIDSession 负责（整体编码为一个字典）。
struct LoginGuardStore: Codable, Equatable {
    private(set) var byAccount: [String: LoginGuard] = [:]

    func guardState(for appleID: String) -> LoginGuard {
        byAccount[appleID] ?? LoginGuard()
    }

    func canAttempt(for appleID: String, manual: Bool, now: Date = Date()) -> Bool {
        guardState(for: appleID).canAttempt(manual: manual, now: now)
    }

    func remainingPause(for appleID: String, now: Date = Date()) -> TimeInterval {
        guardState(for: appleID).remainingPause(now: now)
    }

    mutating func recordSuccess(for appleID: String) {
        var state = guardState(for: appleID)
        state.recordSuccess()
        byAccount[appleID] = state
    }

    mutating func recordFailure(for appleID: String, _ kind: AuthFailureKind, now: Date = Date()) {
        var state = guardState(for: appleID)
        state.recordFailure(kind, now: now)
        byAccount[appleID] = state
    }

    mutating func pruneExpiredPause(for appleID: String, now: Date = Date()) {
        guard byAccount[appleID] != nil else { return }
        var state = guardState(for: appleID)
        state.pruneExpiredPause(now: now)
        byAccount[appleID] = state
    }

    /// 旧版全局熔断状态转入时使用：该账号已有记录则不覆盖（新存储优先）。
    mutating func seed(_ state: LoginGuard, for appleID: String) {
        if byAccount[appleID] == nil {
            byAccount[appleID] = state
        }
    }
}

extension AuthFailureKind {
    var storageKey: String {
        switch self {
        case .rejection: return "rejection"
        case .locked: return "locked"
        case .busy: return "busy"
        case .needsInteractive: return "needsInteractive"
        case .other: return "other"
        }
    }

    /// 从登录错误推导失败分类。锁号文案优先于错误码。
    static func classify(_ error: Error) -> AuthFailureKind {
        guard let authError = error as? AppleAuthError else { return .other }
        switch authError {
        case .invalidCredentials:
            return .rejection
        case .server(let code, let message):
            let lower = message.lowercased()
            if lower.contains("locked") || lower.contains("disabled") || lower.contains("锁定") {
                return .locked
            }
            if [-22406, -20101, -22410, -22411].contains(code) {
                return .rejection
            }
            return .other
        case .network(let message):
            if message.contains("503") || message.contains("429") {
                return .busy
            }
            return .other
        case .anisetteUnavailable, .twoFactorNotStarted, .protocolError:
            return .other
        }
    }
}
