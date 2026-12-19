import Foundation
import Observation

/// 系统文件夹导入：用户在文件 App 中选一个文件夹，LoopSign 保存其书签，
/// 之后在签名页直接列出文件夹里的 IPA（顶层 + 一层子目录），点选即导入签名。
/// 文件夹可能位于本机、iCloud Drive 或第三方文件提供方，访问全程走安全作用域书签。
@MainActor
@Observable
final class FolderLibrary {
    struct Entry: Identifiable, Equatable {
        let url: URL
        let name: String
        let size: Int64
        let modifiedAt: Date?

        var id: String { url.path }
        var sizeText: String {
            ByteCountFormatter.string(fromByteCount: size, countStyle: .file)
        }
    }

    private(set) var folderName: String?
    private(set) var entries: [Entry] = []
    private(set) var isLoading = false
    private(set) var lastError: String?
    private(set) var needsRepick = false

    private let bookmarkKey = "import.folderBookmark"
    private let nameKey = "import.folderName"

    var hasFolder: Bool { folderName != nil }

    init() {
        folderName = SharedContainer.defaults.string(forKey: nameKey)
        if hasFolder {
            Task { await refresh() }
        }
    }

    /// 保存用户在文件选择器里选的文件夹并立即刷新列表。
    func pickFolder(url: URL) async {
        let scoped = url.startAccessingSecurityScopedResource()
        defer {
            if scoped { url.stopAccessingSecurityScopedResource() }
        }
        do {
            let bookmark = try url.bookmarkData(options: [], includingResourceValuesForKeys: nil, relativeTo: nil)
            SharedContainer.defaults.set(bookmark, forKey: bookmarkKey)
            SharedContainer.defaults.set(url.lastPathComponent, forKey: nameKey)
            folderName = url.lastPathComponent
            needsRepick = false
            lastError = nil
            await refresh()
        } catch {
            lastError = "无法保存文件夹访问权限：\(error.localizedDescription)"
        }
    }

    func removeFolder() {
        SharedContainer.defaults.removeObject(forKey: bookmarkKey)
        SharedContainer.defaults.removeObject(forKey: nameKey)
        folderName = nil
        entries = []
        needsRepick = false
        lastError = nil
    }

    /// 在文件夹安全作用域授权有效期内执行导入：条目 URL 来自扫描期，
    /// 扫描结束后授权已释放，复制前必须重新打开授权并持有到复制完成。
    func withFolderAccess(_ body: () async -> Void) async {
        guard let bookmark = SharedContainer.defaults.data(forKey: bookmarkKey) else {
            await body()
            return
        }
        var stale = false
        guard let folderURL = try? URL(resolvingBookmarkData: bookmark, options: [.withoutUI], relativeTo: nil, bookmarkDataIsStale: &stale) else {
            await body()
            return
        }
        let scoped = folderURL.startAccessingSecurityScopedResource()
        defer {
            if scoped { folderURL.stopAccessingSecurityScopedResource() }
        }
        await body()
    }

    /// 重新扫描已选文件夹里的 IPA。
    func refresh() async {
        guard let bookmark = SharedContainer.defaults.data(forKey: bookmarkKey) else { return }
        isLoading = true
        defer { isLoading = false }
        do {
            let scanned = try await Task.detached(priority: .userInitiated) {
                try Self.scan(bookmark: bookmark)
            }.value
            entries = scanned
            needsRepick = false
            lastError = nil
        } catch {
            entries = []
            needsRepick = true
            lastError = "文件夹不可用（可能已被移动或权限失效），请重新选择。\(error.localizedDescription)"
        }
    }

    private nonisolated static func scan(bookmark: Data) throws -> [Entry] {
        var stale = false
        let folderURL = try URL(resolvingBookmarkData: bookmark, options: [.withoutUI], relativeTo: nil, bookmarkDataIsStale: &stale)
        let scoped = folderURL.startAccessingSecurityScopedResource()
        defer {
            if scoped { folderURL.stopAccessingSecurityScopedResource() }
        }
        let manager = FileManager.default
        let keys: [URLResourceKey] = [.fileSizeKey, .contentModificationDateKey, .isDirectoryKey]
        var result: [Entry] = []

        func collect(in directory: URL, depth: Int) {
            guard let contents = try? manager.contentsOfDirectory(at: directory, includingPropertiesForKeys: keys) else { return }
            for item in contents {
                let values = try? item.resourceValues(forKeys: Set(keys))
                if values?.isDirectory == true {
                    if depth < 1 { collect(in: item, depth: depth + 1) }
                    continue
                }
                guard item.pathExtension.lowercased() == "ipa" else { continue }
                result.append(Entry(url: item,
                                    name: item.lastPathComponent,
                                    size: Int64(values?.fileSize ?? 0),
                                    modifiedAt: values?.contentModificationDate))
            }
        }
        collect(in: folderURL, depth: 0)
        return result.sorted { ($0.modifiedAt ?? .distantPast) > ($1.modifiedAt ?? .distantPast) }
    }
}
