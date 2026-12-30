import Foundation

/// 项目卡「已签名」标记的记录匹配（纯逻辑，供单测）。
///
/// 匹配顺序：
/// 1. 路径：规范化后相等，或记录的绝对路径以项目的容器相对路径结尾
///    （重装/换签名后数据容器 UUID 会变，旧记录里的绝对路径随之失效，
///    但 Projects/<uuid>.ipa 这段相对路径不变）；
/// 2. Bundle ID + 版本号（版本号归一化：去空白、去 v 前缀）；
/// 3. Bundle ID + 文件名；
/// 4. Bundle ID 兜底，仅当该 ID 只有一个项目时启用——同 ID 多个项目
///    （如两个版本的漫画坞）共用兜底会让每张卡都挂上标记。
enum SignedRecordMatcher {
    static func record(for project: ProjectRecord,
                       in records: [SignedAppRecord],
                       allProjects: [ProjectRecord]) -> SignedAppRecord? {
        // 1. 路径匹配
        let projectPath = normalizedPath(project.fileURL.path)
        let relativeSuffix = "/" + project.relativePath.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let byPath = records.filter { record in
            let recordPath = normalizedPath(record.originalIPAPath)
            return recordPath == projectPath || recordPath.hasSuffix(relativeSuffix)
        }
        if let match = latest(byPath) { return match }

        let sameBundle = records.filter { $0.bundleID == project.bundleID }
        guard !sameBundle.isEmpty else { return nil }

        // 2. Bundle ID + 版本号
        let projectVersion = normalizedVersion(project.version)
        if !projectVersion.isEmpty {
            let byVersion = sameBundle.filter { normalizedVersion($0.version) == projectVersion }
            if let match = latest(byVersion) { return match }
        }

        // 3. Bundle ID + 文件名。文件名常不带版本（如 MangaDock.ipa 各版本同名），
        // 双方版本号都已知且不同时不许靠文件名误标新导入的未签名版本
        // （v3.40 导入即显示 v3.39 的已签名标记，2026-12-24 真机）。
        let byFileName = sameBundle.filter { record in
            URL(fileURLWithPath: record.originalIPAPath).lastPathComponent
                .caseInsensitiveCompare(project.fileName) == .orderedSame
                && versionsCompatible(projectVersion, normalizedVersion(record.version))
        }
        if let match = latest(byFileName) { return match }

        // 4. 单项目 Bundle ID 兜底：该 ID 只有一个项目时不存在串卡问题，
        // 路径/版本/文件名都对不上也标记（记录可能是该项目旧版本的签名）。
        // 跨版本误标防护靠第 3 步文件名版本门 + 本步单项目计数：
        // 同 ID 多版本时计数 >1 直接返回 nil，v3.40 不会挂 v3.39 的标记。
        guard allProjects.filter({ $0.bundleID == project.bundleID }).count == 1 else { return nil }
        return latest(sameBundle)
    }

    /// 路径规范化：标准化（消解 . / .. 与重复斜杠）、去尾随斜杠、
    /// 去 /private 前缀（/var 与 /private/var 是同一位置的两种写法）。
    static func normalizedPath(_ path: String) -> String {
        var result = URL(fileURLWithPath: path).standardizedFileURL.path
        while result.count > 1, result.hasSuffix("/") {
            result.removeLast()
        }
        if result.hasPrefix("/private/") {
            result = String(result.dropFirst("/private".count))
        }
        return result
    }

    /// 版本号归一化：去空白、去 v/V 前缀、转小写（3.39 与 v3.39 等价）。
    static func normalizedVersion(_ version: String) -> String {
        var result = version.trimmingCharacters(in: .whitespaces).lowercased()
        if result.hasPrefix("v") {
            result.removeFirst()
        }
        return result
    }

    /// 版本兼容：任一未知（空）视为可匹配，双方已知必须相等。
    static func versionsCompatible(_ lhs: String, _ rhs: String) -> Bool {
        lhs.isEmpty || rhs.isEmpty || lhs == rhs
    }

    private static func latest(_ records: [SignedAppRecord]) -> SignedAppRecord? {
        records.max { $0.signedAt < $1.signedAt }
    }
}
