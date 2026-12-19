import Foundation
import Observation

/// 一条导入的 IPA 项目（「项目」页卡片的数据源）。
struct ProjectRecord: Codable, Identifiable, Hashable {
    enum Source: String, Codable {
        case file        // 系统文件选择器
        case folder      // 系统文件夹
        case url         // 输入链接下载
        case openIn      // 「用回环签打开」
        case migrated    // 旧版 Imports 迁移
    }

    var id: UUID = UUID()
    var fileName: String
    /// 相对 SharedContainer.rootURL 的路径，如 Projects/<uuid>.ipa
    var relativePath: String
    var appName: String
    var bundleID: String
    var version: String
    var buildNumber: String
    var minimumOS: String
    var size: Int64
    var pluginCount: Int = 0
    var hasWatchApp: Bool = false
    var source: Source
    var importedAt: Date = Date()
    /// 相对路径的图标 PNG（Projects/Icons/<uuid>.png），提取不到为 nil
    var iconRelativePath: String?
    /// 详情页的签名设置（Bundle ID、应用名等），续签复用。
    var signSettings: ProjectSignSettings?
    /// 用户重命名的项目标题；nil 用 IPA 内的应用名。
    var renamedTitle: String?

    var title: String { renamedTitle ?? appName }

    var fileURL: URL { SharedContainer.rootURL.appendingPathComponent(relativePath) }
    var iconURL: URL? { iconRelativePath.map { SharedContainer.rootURL.appendingPathComponent($0) } }
    var sizeText: String { ByteCountFormatter.string(fromByteCount: size, countStyle: .file) }
    var versionText: String { version.isEmpty ? "—" : "v\(version)" }
}

/// 导入 IPA 的项目库：文件存 Projects/，元数据存 projects.json。
@MainActor
@Observable
final class ProjectStore {
    private(set) var projects: [ProjectRecord] = []
    private(set) var isImporting = false
    private(set) var importStatus: String?
    var lastError: String?

    private let projectsURL = SharedContainer.fileURL("projects.json")
    private let projectsDirectory = SharedContainer.rootURL.appendingPathComponent("Projects", isDirectory: true)
    private let iconsDirectory = SharedContainer.rootURL.appendingPathComponent("Projects/Icons", isDirectory: true)

    init() {
        load()
    }

    func load() {
        // 保持落盘顺序：手动排序（move）靠顺序本身持久化，不能再按导入时间重排，
        // 否则重启后顺序会被打回导入时间序（0.2.2 审计发现）。
        if let data = try? Data(contentsOf: projectsURL),
           let decoded = Self.decodeProjects(data) {
            projects = decoded
        }
    }

    nonisolated static func decodeProjects(_ data: Data) -> [ProjectRecord]? {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode([ProjectRecord].self, from: data)
    }

    func project(forBundleID bundleID: String) -> ProjectRecord? {
        projects.first { $0.bundleID == bundleID }
    }

    func project(id: UUID) -> ProjectRecord? {
        projects.first { $0.id == id }
    }

    // MARK: - 导入

    /// 导入串行链：多选时选择器逐个回调、每个回调起一个 Task，若直接用
    /// isImporting 守卫，后到的导入会在前一个挂起时被静默丢弃（0.2.2 审计发现，
    /// 多选实际只进第一个）。所有导入排到同一条链上顺序执行。
    private var importTail: Task<ProjectRecord?, Never>?

    private func enqueueImport(_ work: @escaping @MainActor () async -> ProjectRecord?) async -> ProjectRecord? {
        let previous = importTail
        // 本类是 @MainActor，Task 继承主 actor 隔离，链上任务严格顺序执行
        let task = Task { () -> ProjectRecord? in
            _ = await previous?.value
            return await work()
        }
        importTail = task
        return await task.value
    }

    /// 从任意 URL 导入（文件选择器 asCopy、文件夹条目、open-in 均走这里）。
    @discardableResult
    func importIPA(from source: URL, sourceKind: ProjectRecord.Source) async -> ProjectRecord? {
        await enqueueImport { [weak self] in
            guard let self else { return nil }
            return await self.performImportIPA(from: source, sourceKind: sourceKind)
        }
    }

    private func performImportIPA(from source: URL, sourceKind: ProjectRecord.Source) async -> ProjectRecord? {
        isImporting = true
        importStatus = "正在导入 \(source.lastPathComponent)…"
        defer { isImporting = false; importStatus = nil }
        do {
            let directory = projectsDirectory
            let icons = iconsDirectory
            let record = try await Task.detached(priority: .userInitiated) {
                try Self.copyAndBuildRecord(from: source, projectsDirectory: directory, iconsDirectory: icons, sourceKind: sourceKind)
            }.value
            upsert(record)
            AppLog.info("import", "项目导入成功：\(record.appName)（\(record.bundleID)）")
            return record
        } catch {
            AppLog.error("import", "项目导入失败：\(error.localizedDescription)")
            lastError = error.localizedDescription
            return nil
        }
    }

    /// 输入链接导入：下载到临时文件后走同一导入流水线。
    @discardableResult
    func importFromURL(_ urlString: String) async -> ProjectRecord? {
        await enqueueImport { [weak self] in
            guard let self else { return nil }
            return await self.performImportFromURL(urlString)
        }
    }

    private func performImportFromURL(_ urlString: String) async -> ProjectRecord? {
        let trimmed = urlString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed), let scheme = url.scheme, scheme == "https" || scheme == "http" else {
            lastError = "链接无效，请粘贴完整的 https 下载地址。"
            return nil
        }
        isImporting = true
        importStatus = "正在下载安装包…"
        defer { isImporting = false; importStatus = nil }
        do {
            let (tempURL, response) = try await URLSession.shared.download(from: url)
            if let http = response as? HTTPURLResponse, http.statusCode != 200 {
                throw ProjectImportError.downloadFailed(http.statusCode)
            }
            let name = response.suggestedFilename ?? url.lastPathComponent
            let fileName = name.lowercased().hasSuffix(".ipa") ? name : "\(name).ipa"
            let staged = FileManager.default.temporaryDirectory.appendingPathComponent(fileName)
            try? FileManager.default.removeItem(at: staged)
            try FileManager.default.moveItem(at: tempURL, to: staged)
            defer { try? FileManager.default.removeItem(at: staged) }
            importStatus = "下载完成，正在导入…"
            let directory = projectsDirectory
            let icons = iconsDirectory
            let record = try await Task.detached(priority: .userInitiated) {
                try Self.copyAndBuildRecord(from: staged, projectsDirectory: directory, iconsDirectory: icons, sourceKind: .url)
            }.value
            upsert(record)
            AppLog.info("import", "链接导入成功：\(record.appName)（\(record.bundleID)）")
            return record
        } catch {
            AppLog.error("import", "链接导入失败：\(error.localizedDescription)")
            lastError = error.localizedDescription
            return nil
        }
    }

    func updateSettings(id: UUID, _ settings: ProjectSignSettings) {
        guard let index = projects.firstIndex(where: { $0.id == id }) else { return }
        projects[index].signSettings = settings
        persist()
    }

    func rename(id: UUID, title: String) {
        guard let index = projects.firstIndex(where: { $0.id == id }) else { return }
        let trimmed = title.trimmingCharacters(in: .whitespaces)
        projects[index].renamedTitle = trimmed.isEmpty ? nil : trimmed
        persist()
    }

    func move(id: UUID, offset: Int) {
        guard let index = projects.firstIndex(where: { $0.id == id }) else { return }
        let target = index + offset
        guard projects.indices.contains(target) else { return }
        projects.swapAt(index, target)
        persist()
    }

    func deleteAll() {
        for project in projects {
            try? FileManager.default.removeItem(at: project.fileURL)
            if let icon = project.iconURL { try? FileManager.default.removeItem(at: icon) }
        }
        projects.removeAll()
        persist()
        AppLog.info("project", "已清空全部项目")
    }

    func delete(_ project: ProjectRecord) {
        try? FileManager.default.removeItem(at: project.fileURL)
        if let iconURL = project.iconURL { try? FileManager.default.removeItem(at: iconURL) }
        projects.removeAll { $0.id == project.id }
        persist()
        AppLog.info("import", "项目已删除：\(project.appName)")
    }

    // MARK: - 旧版迁移

    /// 0.2.0 首启：把旧版 Imports/ 里的 IPA 收编为项目，并把已签记录的
    /// originalIPAPath 指到新位置（续签继续用项目文件）。幂等：projects.json
    /// 已存在时直接返回。
    func migrateLegacyImports(store: AppStore) {
        guard projects.isEmpty, !FileManager.default.fileExists(atPath: projectsURL.path) else { return }
        let legacyDirectory = SharedContainer.rootURL.appendingPathComponent("Imports", isDirectory: true)
        guard let files = try? FileManager.default.contentsOfDirectory(at: legacyDirectory, includingPropertiesForKeys: nil) else { return }
        let ipas = files.filter { $0.pathExtension.lowercased() == "ipa" }
        guard !ipas.isEmpty else { return }

        var migrated: [ProjectRecord] = []
        for file in ipas {
            do {
                let record = try Self.copyAndBuildRecord(from: file, projectsDirectory: projectsDirectory, iconsDirectory: iconsDirectory, sourceKind: .migrated)
                migrated.append(record)
                // 已签记录指向旧 Imports 路径时改指新项目文件
                for record2 in store.records where record2.originalIPAPath == file.path {
                    store.update(id: record2.id) { $0.originalIPAPath = record.fileURL.path }
                }
                try? FileManager.default.removeItem(at: file)
            } catch {
                AppLog.warn("import", "旧导入迁移跳过 \(file.lastPathComponent)：\(error.localizedDescription)")
            }
        }
        if !migrated.isEmpty {
            projects = migrated.sorted { $0.importedAt > $1.importedAt }
            persist()
            AppLog.info("import", "旧导入迁移完成：\(migrated.count) 个项目")
        }
    }

    /// 启动时清理完全重复的项目（同 Bundle ID + 版本 + build + 文件大小）。
    /// 旧版 Imports 迁移不去重，同一 IPA 导入多次会攒出多份一模一样的卡片；
    /// 这里只合并字节级等价的重复，不同版本/不同大小的同名项目保留（可故意留多版本）。
    /// 保留者优先已签记录引用的那份，其次带重命名/签名设置的，再次最早导入的；
    /// 被合并者的文件删除，已签记录改指保留者，续签不受影响。
    func dedupeExistingProjects(store: AppStore) {
        let referencedPaths = Set(store.records.map(\.originalIPAPath))
        let outcome = Self.deduplicatedProjects(projects, referencedPaths: referencedPaths)
        guard !outcome.removed.isEmpty else { return }
        let keptByGroup = Dictionary(uniqueKeysWithValues: outcome.kept.map { (Self.duplicateKey($0), $0) })
        for removed in outcome.removed {
            if let keeper = keptByGroup[Self.duplicateKey(removed)] {
                for record in store.records where record.originalIPAPath == removed.fileURL.path {
                    store.update(id: record.id) { $0.originalIPAPath = keeper.fileURL.path }
                }
            }
            try? FileManager.default.removeItem(at: removed.fileURL)
            if let iconURL = removed.iconURL { try? FileManager.default.removeItem(at: iconURL) }
        }
        projects = outcome.kept
        persist()
        AppLog.info("import", "重复项目已合并：清理 \(outcome.removed.count) 份完全重复的导入")
    }

    /// 纯逻辑：把完全重复的项目合并为一份。保留者占组内首次出现的位置，
    /// 顺序不乱；保留者缺重命名/签名设置时从被合并者继承。
    nonisolated static func deduplicatedProjects(_ projects: [ProjectRecord],
                                                 referencedPaths: Set<String>) -> (kept: [ProjectRecord], removed: [ProjectRecord]) {
        var groups: [String: [ProjectRecord]] = [:]
        var groupOrder: [String] = []
        for project in projects {
            let key = duplicateKey(project)
            if groups[key] == nil { groupOrder.append(key) }
            groups[key, default: []].append(project)
        }
        var kept: [ProjectRecord] = []
        var removed: [ProjectRecord] = []
        for key in groupOrder {
            let members = groups[key] ?? []
            guard members.count > 1 else {
                kept.append(contentsOf: members)
                continue
            }
            var keeper = members.min { lhs, rhs in
                keeperRank(lhs, referencedPaths: referencedPaths) < keeperRank(rhs, referencedPaths: referencedPaths)
            } ?? members[0]
            for member in members where member.id != keeper.id {
                if keeper.renamedTitle == nil { keeper.renamedTitle = member.renamedTitle }
                if keeper.signSettings == nil { keeper.signSettings = member.signSettings }
                removed.append(member)
            }
            kept.append(keeper)
        }
        return (kept, removed)
    }

    private nonisolated static func duplicateKey(_ project: ProjectRecord) -> String {
        // 大小为 0 的记录信息不全，不参与合并（key 带 id 使其自成一组）
        guard project.size > 0 else { return "unique-\(project.id.uuidString)" }
        return "\(project.bundleID)|\(project.version)|\(project.buildNumber)|\(project.size)"
    }

    private nonisolated static func keeperRank(_ project: ProjectRecord, referencedPaths: Set<String>) -> (Int, Date) {
        let referenced = referencedPaths.contains(project.fileURL.path) ? 0 : 1
        let customized = (project.renamedTitle != nil || project.signSettings != nil) ? 0 : 1
        return (referenced * 2 + customized, project.importedAt)
    }

    /// 给还没有图标的项目补提取一次（旧版本提取不到的 Assets.car 图标等）。
    func backfillMissingIcons() {
        var changed = false
        for index in projects.indices where projects[index].iconRelativePath == nil {
            let project = projects[index]
            guard FileManager.default.fileExists(atPath: project.fileURL.path) else { continue }
            let extracted = IPAIconExtractor.extract(from: project.fileURL)
            guard let iconData = extracted.iconData else { continue }
            let iconURL = iconsDirectory.appendingPathComponent("\(project.id.uuidString).png")
            try? FileManager.default.createDirectory(at: iconsDirectory, withIntermediateDirectories: true)
            guard (try? iconData.write(to: iconURL, options: [.atomic])) != nil else { continue }
            projects[index].iconRelativePath = "Projects/Icons/\(project.id.uuidString).png"
            changed = true
        }
        if changed {
            persist()
            AppLog.info("import", "已为缺少图标的项目补提取图标")
        }
    }

    // MARK: - 内部

    private func upsert(_ record: ProjectRecord) {
        let outcome = Self.upsertedProjects(projects, inserting: record)
        projects = outcome.projects
        if let replaced = outcome.replaced {
            // 新文件覆盖到旧路径：已签记录的 originalIPAPath 继续有效，
            // 续签不必退回用已签名包重签（0.2.2 审计发现）。
            let merged = projects.first { $0.id == replaced.id }
            if let merged, merged.relativePath == replaced.relativePath, record.relativePath != replaced.relativePath {
                try? FileManager.default.removeItem(at: replaced.fileURL)
                if (try? FileManager.default.moveItem(at: record.fileURL, to: replaced.fileURL)) == nil {
                    // 移动失败时把路径改回新文件位置，避免记录指向不存在的文件
                    if let index = projects.firstIndex(where: { $0.id == replaced.id }) {
                        projects[index].relativePath = record.relativePath
                    }
                }
            }
            if let oldIcon = replaced.iconURL, oldIcon != merged?.iconURL {
                try? FileManager.default.removeItem(at: oldIcon)
            }
        }
        persist()
    }

    /// 纯逻辑：把新记录并入项目列表。同 Bundle ID + 文件名视为同一项目重导入：
    /// 保留原位置、id、文件路径、重命名与签名设置，只刷新包元数据；
    /// 新项目插到最前。手动顺序不被导入打乱。
    nonisolated static func upsertedProjects(_ projects: [ProjectRecord], inserting record: ProjectRecord) -> (projects: [ProjectRecord], replaced: ProjectRecord?) {
        var result = projects
        if let index = result.firstIndex(where: { $0.bundleID == record.bundleID && $0.fileName == record.fileName }) {
            let old = result[index]
            var merged = record
            merged.id = old.id
            merged.relativePath = old.relativePath
            merged.importedAt = old.importedAt
            merged.renamedTitle = old.renamedTitle
            merged.signSettings = old.signSettings
            result[index] = merged
            return (result, old)
        }
        result.insert(record, at: 0)
        return (result, nil)
    }

    private func persist() {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? encoder.encode(projects) {
            try? data.write(to: projectsURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        }
    }

    nonisolated static func copyAndBuildRecord(from source: URL, projectsDirectory: URL, iconsDirectory: URL, sourceKind: ProjectRecord.Source) throws -> ProjectRecord {
        guard source.pathExtension.lowercased() == "ipa" else {
            throw ProjectImportError.notIPA
        }
        let scoped = source.startAccessingSecurityScopedResource()
        defer { if scoped { source.stopAccessingSecurityScopedResource() } }

        try FileManager.default.createDirectory(at: projectsDirectory, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: iconsDirectory, withIntermediateDirectories: true)

        let id = UUID()
        let destination = projectsDirectory.appendingPathComponent("\(id.uuidString).ipa")
        var coordinationError: NSError?
        var copyError: Error?
        let coordinator = NSFileCoordinator(filePresenter: nil)
        coordinator.coordinate(readingItemAt: source, options: [], error: &coordinationError) { coordinatedURL in
            do { try FileManager.default.copyItem(at: coordinatedURL, to: destination) }
            catch { copyError = error }
        }
        if let coordinationError { throw coordinationError }
        if let copyError { throw copyError }

        do {
            let metadata = try IPAInspector.inspect(url: destination)
            let extracted = IPAIconExtractor.extract(from: destination)
            var iconRelativePath: String?
            if let iconData = extracted.iconData {
                let iconURL = iconsDirectory.appendingPathComponent("\(id.uuidString).png")
                try iconData.write(to: iconURL, options: [.atomic])
                iconRelativePath = "Projects/Icons/\(id.uuidString).png"
            }
            let size = (try? destination.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
            return ProjectRecord(id: id,
                                 fileName: source.lastPathComponent,
                                 relativePath: "Projects/\(id.uuidString).ipa",
                                 appName: metadata.appName,
                                 bundleID: metadata.bundleID,
                                 version: metadata.version,
                                 buildNumber: metadata.buildNumber,
                                 minimumOS: metadata.minimumOS,
                                 size: Int64(size),
                                 pluginCount: extracted.pluginCount,
                                 hasWatchApp: extracted.hasWatchApp,
                                 source: sourceKind,
                                 iconRelativePath: iconRelativePath)
        } catch {
            try? FileManager.default.removeItem(at: destination)
            throw error
        }
    }
}

enum ProjectImportError: LocalizedError {
    case notIPA
    case downloadFailed(Int)

    var errorDescription: String? {
        switch self {
        case .notIPA: return "请选择扩展名为 .ipa 的安装包。"
        case .downloadFailed(let code): return "下载失败（HTTP \(code)），请检查链接。"
        }
    }
}
