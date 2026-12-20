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
    /// 上次尝试提取图标的时间，失败也记录：启动补提取据此跳过已尝试过的项目，
    /// 不再每次启动重复解析提不到图标的大包（0.2.4 审计修复）。
    /// 可选字段，旧版 projects.json 缺此键时合成 Codable 以 nil 兼容解码。
    var iconAttemptedAt: Date?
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

    /// 已签记录库（AppModel 注入）：导入成功后把指向已删文件的已签记录改指新项目文件。
    weak var appStore: AppStore?

    /// 本轮导入链的最近一次失败：链内有失败时，后续成功不再清 lastError，
    /// 链排空后的界面状态即「全成功清零、有失败保留最近一次失败」。
    private var importChainFailure: String?
    /// 导入链在途深度：0→1 视为新链开始，重置链失败记录。
    private var importChainDepth = 0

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
        if importChainDepth == 0 { importChainFailure = nil }
        importChainDepth += 1
        let previous = importTail
        // 本类是 @MainActor，Task 继承主 actor 隔离，链上任务严格顺序执行
        let task = Task { [weak self] () -> ProjectRecord? in
            _ = await previous?.value
            let result = await work()
            self?.importChainDepth -= 1
            return result
        }
        importTail = task
        return await task.value
    }

    /// 导入失败：立即显示，并记为本轮链失败（后续成功不再清掉它）。
    private func noteImportFailure(_ message: String) {
        importChainFailure = message
        lastError = message
    }

    /// 导入成功：本轮链至今无失败才清掉旧错误卡（0.2.4 审计修复：
    /// 此前导入成功不清 lastError，旧错误卡一直挂在项目页）。
    private func noteImportSuccess() {
        if importChainFailure == nil { lastError = nil }
    }

    /// 用户手动关闭错误卡。
    func clearLastError() {
        lastError = nil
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
            finishImport(record)
            AppLog.info("import", "项目导入成功：\(record.appName)（\(record.bundleID)）")
            return record
        } catch {
            AppLog.error("import", "项目导入失败：\(error.localizedDescription)")
            noteImportFailure(error.localizedDescription)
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
            noteImportFailure("链接无效，请粘贴完整的 https 下载地址。")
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
            finishImport(record)
            AppLog.info("import", "链接导入成功：\(record.appName)（\(record.bundleID)）")
            return record
        } catch {
            AppLog.error("import", "链接导入失败：\(error.localizedDescription)")
            noteImportFailure(error.localizedDescription)
            return nil
        }
    }

    /// 保存项目自定义图标（1024 PNG 已由调用方归一化），返回文件名。
    func saveCustomIcon(id: UUID, pngData: Data) -> String? {
        try? FileManager.default.createDirectory(at: iconsDirectory, withIntermediateDirectories: true)
        let fileName = "custom-\(id.uuidString).png"
        do {
            try pngData.write(to: iconsDirectory.appendingPathComponent(fileName), options: [.atomic])
            return fileName
        } catch {
            AppLog.error("project", "自定义图标保存失败：\(error.localizedDescription)")
            return nil
        }
    }

    func customIconURL(fileName: String) -> URL {
        iconsDirectory.appendingPathComponent(fileName)
    }

    func removeCustomIcon(fileName: String) {
        try? FileManager.default.removeItem(at: customIconURL(fileName: fileName))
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
            if let custom = project.signSettings?.customIconFileName, !custom.isEmpty {
                removeCustomIcon(fileName: custom)
            }
        }
        projects.removeAll()
        persist()
        AppLog.info("project", "已清空全部项目")
    }

    func delete(_ project: ProjectRecord) {
        try? FileManager.default.removeItem(at: project.fileURL)
        if let iconURL = project.iconURL { try? FileManager.default.removeItem(at: iconURL) }
        if let custom = project.signSettings?.customIconFileName, !custom.isEmpty {
            removeCustomIcon(fileName: custom)
        }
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


    private nonisolated static func keeperRank(_ project: ProjectRecord, referencedPaths: Set<String>) -> (Int, Date) {
        let referenced = referencedPaths.contains(project.fileURL.path) ? 0 : 1
        let customized = (project.renamedTitle != nil || project.signSettings != nil) ? 0 : 1
        return (referenced * 2 + customized, project.importedAt)
    }

    /// 纯逻辑：是否需要补提取图标。已尝试过仍无图标的项目跳过（负缓存），
    /// 重导入会以新记录的尝试时间刷新该标记，等于重新给一次机会（供单测）。
    nonisolated static func needsIconBackfill(_ project: ProjectRecord) -> Bool {
        project.iconRelativePath == nil && project.iconAttemptedAt == nil
    }

    /// 给还没有图标的项目补提取一次（旧版本提取不到的 Assets.car 图标等）。
    /// 解析 IPA（尤其 Assets.car）不便宜：提取放后台队列，启动时异步调用、
    /// 不阻塞首帧；尝试结果（成败都）回主线程落盘，失败也写负缓存标记，
    /// 下次启动直接跳过（0.2.4 审计修复）。
    func backfillMissingIcons() async {
        let candidates: [(id: UUID, fileURL: URL)] = projects
            .filter { Self.needsIconBackfill($0) && FileManager.default.fileExists(atPath: $0.fileURL.path) }
            .map { ($0.id, $0.fileURL) }
        guard !candidates.isEmpty else { return }
        let results: [(UUID, Data?)] = await Task.detached(priority: .utility) {
            candidates.map { ($0.id, IPAIconExtractor.extract(from: $0.fileURL).iconData) }
        }.value
        var changed = false
        var filled = 0
        for (id, iconData) in results {
            guard let index = projects.firstIndex(where: { $0.id == id }) else { continue }
            projects[index].iconAttemptedAt = Date()
            changed = true
            guard let iconData else { continue }
            let iconURL = iconsDirectory.appendingPathComponent("\(id.uuidString).png")
            try? FileManager.default.createDirectory(at: iconsDirectory, withIntermediateDirectories: true)
            guard (try? iconData.write(to: iconURL, options: [.atomic])) != nil else { continue }
            projects[index].iconRelativePath = "Projects/Icons/\(id.uuidString).png"
            filled += 1
        }
        if changed {
            persist()
            AppLog.info("import", "图标补提取完成：尝试 \(results.count) 个，补上 \(filled) 个")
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

    /// 导入成功收尾：并入项目库、修复已签记录的失效原包路径、按链状态清错误卡。
    private func finishImport(_ record: ProjectRecord) {
        upsert(record)
        healSignedRecords(forImported: record)
        noteImportSuccess()
    }

    /// 删项目后重导入同一 IPA 的自愈（0.2.4 审计修复）：同 Bundle ID 的已签记录
    /// 若 originalIPAPath 指向的文件已不存在，改指到新导入项目的文件并落盘，
    /// 续签继续用原包，不必退回用已签名包重签。RenewalEngine.originalURL 的
    /// 已签名包兜底保留不动，只补这一处自愈。
    private func healSignedRecords(forImported record: ProjectRecord) {
        guard let appStore else { return }
        // upsert 合并重导入时最终路径是旧项目路径，取合并后的项目文件为准
        let final = projects.first { $0.bundleID == record.bundleID && $0.fileName == record.fileName } ?? record
        let ids = Self.healableRecordIDs(records: appStore.records, bundleID: final.bundleID) {
            FileManager.default.fileExists(atPath: $0)
        }
        guard !ids.isEmpty else { return }
        for id in ids {
            appStore.update(id: id) { $0.originalIPAPath = final.fileURL.path }
        }
        AppLog.info("import", "已签记录原包路径已自愈指向重导入项目：\(final.appName)（\(ids.count) 条）")
    }

    /// 纯逻辑：同 Bundle ID 且原包文件已不存在的已签记录（供单测）。
    nonisolated static func healableRecordIDs(records: [SignedAppRecord],
                                              bundleID: String,
                                              fileExists: (String) -> Bool) -> [UUID] {
        records.filter { $0.bundleID == bundleID && !fileExists($0.originalIPAPath) }.map(\.id)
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
            // 图标与尝试标记用新导入的：重导入等于重新提取一次，
            // 旧负缓存随之重置，不会挡住新提取器/新包的图标
            merged.iconAttemptedAt = record.iconAttemptedAt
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
                                 iconRelativePath: iconRelativePath,
                                 // 导入时已用当前提取器尝试过，成败都记时间，
                                 // 启动补提取不再重复解析提不到图标的包
                                 iconAttemptedAt: Date())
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


/// 分享导出：把内部 UUID 命名的 IPA 以应用名硬链接到临时目录再分享，
/// 分享面板里显示的是应用名而不是内部文件名。
enum ShareExport {
    static func friendlyURL(source: URL, displayName: String) -> URL {
        let safe = displayName
            .components(separatedBy: CharacterSet(charactersIn: "/:\\?%*|\"<>"))
            .joined(separator: "-")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let name = (safe.isEmpty ? "App" : safe) + ".ipa"
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("ShareExports", isDirectory: true)
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let destination = directory.appendingPathComponent(name)
        try? FileManager.default.removeItem(at: destination)
        do {
            try FileManager.default.linkItem(at: source, to: destination)
        } catch {
            try? FileManager.default.copyItem(at: source, to: destination)
        }
        return FileManager.default.fileExists(atPath: destination.path) ? destination : source
    }
}
