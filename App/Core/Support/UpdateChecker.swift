import Foundation

/// 检查更新（查自己）：GitHub Releases 最新版与当前版本比对。
/// 参考 XMGO / MangaDock 的检查更新路子：设置页入口手动触发、
/// 有新版弹窗跳 Release 页下载、失败明确提示（不装死）。
enum UpdateChecker {
    static let repository = "kar-liang/LoopSign"
    static var latestReleaseAPI: URL {
        URL(string: "https://api.github.com/repos/\(repository)/releases/latest")!
    }
    static var releasesPage: URL {
        URL(string: "https://github.com/\(repository)/releases")!
    }

    struct Release: Equatable, Sendable {
        var tagName: String
        var name: String
        var htmlURL: URL
        var body: String
    }

    enum Outcome: Equatable, Sendable {
        case upToDate(current: String, latest: String)
        case updateAvailable(current: String, release: Release)
    }

    enum CheckError: LocalizedError {
        case http(Int)
        case noRelease
        case badResponse
        case network(String)

        var errorDescription: String? {
            switch self {
            case .http(let code): return "检查更新失败：GitHub 返回 HTTP \(code)"
            case .noRelease: return "检查更新失败：仓库暂无 Release"
            case .badResponse: return "检查更新失败：GitHub 响应格式异常"
            case .network(let message): return "检查更新失败：\(message)"
            }
        }
    }

    static var currentVersion: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0"
    }

    static func check(current: String = currentVersion) async throws -> Outcome {
        var request = URLRequest(url: latestReleaseAPI)
        request.timeoutInterval = 20
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.setValue("LoopSign/\(current)", forHTTPHeaderField: "User-Agent")
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await URLSession.shared.data(for: request)
        } catch {
            throw CheckError.network(error.localizedDescription)
        }
        guard let http = response as? HTTPURLResponse else { throw CheckError.badResponse }
        if http.statusCode == 404 { throw CheckError.noRelease }
        guard http.statusCode == 200 else { throw CheckError.http(http.statusCode) }
        let release = try parseRelease(data)
        return outcome(current: current, release: release)
    }

    /// 解析 GitHub latest release JSON（纯逻辑，供单测）。
    static func parseRelease(_ data: Data) throws -> Release {
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let tag = json["tag_name"] as? String, !tag.isEmpty,
              let html = json["html_url"] as? String, let url = URL(string: html) else {
            throw CheckError.badResponse
        }
        return Release(tagName: tag,
                       name: (json["name"] as? String) ?? tag,
                       htmlURL: url,
                       body: (json["body"] as? String) ?? "")
    }

    static func outcome(current: String, release: Release) -> Outcome {
        if isNewer(release.tagName, than: current) {
            return .updateAvailable(current: current, release: release)
        }
        return .upToDate(current: current, latest: normalizedVersion(release.tagName))
    }

    /// 版本比较：去 v 前缀、按点分段数值比较（缺段补 0，非数字段按 0）。
    static func isNewer(_ candidate: String, than current: String) -> Bool {
        compare(candidate, current) == .orderedDescending
    }

    static func compare(_ lhs: String, _ rhs: String) -> ComparisonResult {
        let a = segments(lhs)
        let b = segments(rhs)
        for index in 0..<max(a.count, b.count) {
            let x = index < a.count ? a[index] : 0
            let y = index < b.count ? b[index] : 0
            if x != y { return x < y ? .orderedAscending : .orderedDescending }
        }
        return .orderedSame
    }

    static func normalizedVersion(_ raw: String) -> String {
        var value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if value.hasPrefix("v") || value.hasPrefix("V") { value.removeFirst() }
        return value
    }

    private static func segments(_ raw: String) -> [Int] {
        normalizedVersion(raw)
            .split(separator: ".")
            .map { part in Int(part.prefix(while: { $0.isNumber })) ?? 0 }
    }
}
