import Foundation

/// 常开运行日志（XMGO 式）：按天落盘到 Caches/loopsign-logs，保留 3 天，可在设置页导出。
///
/// 安全约束：写入前统一脱敏——邮箱打码、password/token 类键值对抹除、长 base64/hex 串截断。
/// 调用方仍不得把密码、令牌、OTP 全文传进来；脱敏是第二道防线，不是许可证。
enum AppLog {
    enum Level: String {
        case info = "INFO"
        case warn = "WARN"
        case error = "ERROR"
    }

    private static let queue = DispatchQueue(label: "com.loopsign.applog")
    private static let maxRetainedDays = 3

    static var directoryURL: URL {
        let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
        return caches.appendingPathComponent("loopsign-logs", isDirectory: true)
    }

    static var todayFileURL: URL {
        directoryURL.appendingPathComponent("log-\(dayStamp(Date())).txt")
    }

    static func info(_ category: String, _ message: String) {
        write(level: .info, category: category, message: message)
    }

    static func warn(_ category: String, _ message: String) {
        write(level: .warn, category: category, message: message)
    }

    static func error(_ category: String, _ message: String) {
        write(level: .error, category: category, message: message)
    }

    static func errorCountToday() -> Int {
        guard let text = try? String(contentsOf: todayFileURL, encoding: .utf8) else { return 0 }
        return text.components(separatedBy: "[ERROR]").count - 1
    }

    static func clearAll() {
        queue.sync {
            try? FileManager.default.removeItem(at: directoryURL)
        }
    }

    // MARK: - Internals

    private static func write(level: Level, category: String, message: String) {
        let line = "\(timeStamp(Date())) [\(level.rawValue)] [\(category)] \(redact(message))\n"
        queue.async {
            let dir = directoryURL
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            pruneOldFiles(in: dir)
            let url = todayFileURL
            if let handle = try? FileHandle(forWritingTo: url) {
                defer { try? handle.close() }
                _ = try? handle.seekToEnd()
                try? handle.write(contentsOf: Data(line.utf8))
            } else {
                try? Data(line.utf8).write(to: url, options: [.atomic])
            }
        }
    }

    private static func pruneOldFiles(in dir: URL) {
        let cutoff = Calendar.current.date(byAdding: .day, value: -maxRetainedDays, to: Date()) ?? Date()
        let cutoffStamp = dayStamp(cutoff)
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir.path) else { return }
        for name in names where name.hasPrefix("log-") && name.hasSuffix(".txt") {
            let stamp = String(name.dropFirst(4).dropLast(4))
            if stamp < cutoffStamp {
                try? FileManager.default.removeItem(at: dir.appendingPathComponent(name))
            }
        }
    }

    private static func dayStamp(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd"
        return formatter.string(from: date)
    }

    private static func timeStamp(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "HH:mm:ss"
        return formatter.string(from: date)
    }

    /// 脱敏：邮箱打码、敏感键值对抹除、长编码串截断。
    static func redact(_ message: String) -> String {
        var result = message
        result = replace(pattern: #"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"#,
                         in: result) { match in
            guard let at = match.firstIndex(of: "@") else { return "***" }
            let local = match[..<at]
            let domain = match[match.index(after: at)...]
            let head = local.prefix(1)
            return "\(head)***@\(domain)"
        }
        result = replace(pattern: #"(?i)(password|passwd|pwd|token|otp|secret|gs-token|identity-token)\s*[:=]\s*\S+"#,
                         in: result) { match in
            let key = match.split(whereSeparator: { $0 == ":" || $0 == "=" }).first.map(String.init) ?? "secret"
            return "\(key)=<redacted>"
        }
        result = replace(pattern: #"[A-Za-z0-9+/=_-]{48,}"#, in: result) { match in
            "\(match.prefix(8))…<\(match.count) chars>"
        }
        return result
    }

    private static func replace(pattern: String, in text: String, transform: (String) -> String) -> String {
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return text }
        let nsText = text as NSString
        var result = ""
        var lastEnd = 0
        for match in regex.matches(in: text, range: NSRange(location: 0, length: nsText.length)) {
            result += nsText.substring(with: NSRange(location: lastEnd, length: match.range.location - lastEnd))
            result += transform(nsText.substring(with: match.range))
            lastEnd = match.range.location + match.range.length
        }
        result += nsText.substring(from: lastEnd)
        return result
    }
}
