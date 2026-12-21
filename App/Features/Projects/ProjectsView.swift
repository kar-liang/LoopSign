import SwiftUI

/// 项目 Tab：导入的 IPA 库。右上角 + 展开导入方式，左上角菜单做选择/排序/清空；
/// 长按卡片可分享、重命名、删除；点卡片进签名详情。
struct ProjectsView: View {
    @Environment(AppStore.self) private var store
    @Environment(ProjectStore.self) private var projectStore

    @State private var showURLImport = false
    @State private var importURLText = ""
    @State private var pendingDelete: ProjectRecord?
    @State private var showClearAllConfirm = false
    @State private var renaming: ProjectRecord?
    @State private var renameText = ""
    @State private var selectionMode = false
    @State private var selectedIDs: Set<UUID> = []
    @State private var showBatchDeleteConfirm = false
    @State private var reorderMode = false

    var body: some View {
        NavigationStack {
            listContent
        }
    }

    private var listContent: some View {
            ScrollView {
                VStack(spacing: LSTheme.stackSpacing) {
                    header
                    if reorderMode { reorderBar }
                    if let status = projectStore.importStatus {
                        statusCard(status, isError: false)
                    } else if let error = projectStore.lastError {
                        statusCard(error, isError: true)
                    }
                    if projectStore.projects.isEmpty {
                        emptyCard
                    } else {
                        ForEach(projectStore.projects) { project in
                            projectRow(project)
                        }
                    }
                }
                .padding(.horizontal, LSTheme.pagePadding)
                .padding(.top, 8)
                .padding(.bottom, 120)
            }
            .scrollIndicators(.hidden)
            .background { AuroraBackground() }
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if selectionMode {
                    ToolbarItem(placement: .topBarLeading) {
                        Button("全选") { selectedIDs = Set(projectStore.projects.map(\.id)) }
                    }
                    ToolbarItem(placement: .principal) {
                        Text("已选 \(selectedIDs.count)").font(.headline)
                    }
                    ToolbarItem(placement: .topBarTrailing) {
                        Button("完成") {
                            selectedIDs.removeAll()
                            selectionMode = false
                        }
                    }
                } else {
                    ToolbarItem(placement: .topBarLeading) { leadingMenu }
                    ToolbarItem(placement: .topBarTrailing) { importMenu }
                }
            }
            .safeAreaInset(edge: .bottom) {
                if selectionMode { selectionActionBar }
            }
            .modifier(ProjectDialogs(projectStore: projectStore,
                                    showURLImport: $showURLImport,
                                    importURLText: $importURLText,
                                    renaming: $renaming,
                                    renameText: $renameText,
                                    pendingDelete: $pendingDelete,
                                    showClearAllConfirm: $showClearAllConfirm))
            .confirmationDialog("删除选中的 \(selectedIDs.count) 个项目？",
                                isPresented: $showBatchDeleteConfirm,
                                titleVisibility: .visible) {
                Button("删除", role: .destructive) {
                    for project in projectStore.projects where selectedIDs.contains(project.id) {
                        projectStore.delete(project)
                    }
                    selectedIDs.removeAll()
                    selectionMode = false
                }
                Button("取消", role: .cancel) {}
            } message: {
                Text("选中项目的 IPA 文件会一并删除。已签名记录保留，续签将改用已签名包；重新导入同一 IPA 后续签会自动指回新文件。")
            }
    }

    // MARK: - 顶栏菜单

    private var leadingMenu: some View {
        Menu {
            Button {
                selectedIDs.removeAll()
                selectionMode = true
                reorderMode = false
            } label: {
                Label("选择", systemImage: "checkmark.circle")
            }
            Button {
                reorderMode = true
                selectionMode = false
            } label: {
                Label("调整顺序", systemImage: "arrow.up.arrow.down")
            }
            Divider()
            Button(role: .destructive) {
                showClearAllConfirm = true
            } label: {
                Label("清空所有项目", systemImage: "trash")
            }
        } label: {
            Image(systemName: "list.bullet")
                .font(.body.weight(.semibold))
        }
        .disabled(projectStore.projects.isEmpty)
    }

    private var importMenu: some View {
        Menu {
            Button {
                DocumentPickerService.shared.present(mode: .ipa) { _, url in
                    Task { await projectStore.importIPA(from: url, sourceKind: .file) }
                }
            } label: {
                Label("系统文件", systemImage: "doc")
            }
            Button {
                showURLImport = true
            } label: {
                Label("输入链接", systemImage: "link")
            }
        } label: {
            Image(systemName: "plus")
                .font(.body.weight(.semibold))
        }
    }

    // MARK: - 选择/排序工具条

    private var selectionActionBar: some View {
        // 批量删除不可撤销，先弹确认（0.2.4 审计修复：此前点按即删、无确认）
        Button(role: .destructive) {
            showBatchDeleteConfirm = true
        } label: {
            Label("删除 (\(selectedIDs.count))", systemImage: "trash")
                .font(.headline)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 16)
        }
        .buttonStyle(.borderedProminent)
        .tint(LSTheme.rose)
        .disabled(selectedIDs.isEmpty)
        .padding(.horizontal, LSTheme.pagePadding)
        .padding(.vertical, 10)
        .background(Color(uiColor: .secondarySystemGroupedBackground))
        .overlay(alignment: .top) {
            Rectangle().fill(Color(uiColor: .separator).opacity(0.35)).frame(height: 0.5)
        }
    }

    private var reorderBar: some View {
        HStack {
            Text("点箭头调整顺序")
                .font(.subheadline.weight(.semibold))
            Spacer()
            Button("完成") { reorderMode = false }
                .font(.subheadline.weight(.semibold))
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .glassCard(cornerRadius: LSTheme.cornerM)
    }

    // MARK: - 行

    @ViewBuilder
    private func projectRow(_ project: ProjectRecord) -> some View {
        if selectionMode {
            Button {
                if selectedIDs.contains(project.id) {
                    selectedIDs.remove(project.id)
                } else {
                    selectedIDs.insert(project.id)
                }
            } label: {
                HStack(spacing: 12) {
                    Image(systemName: selectedIDs.contains(project.id) ? "checkmark.circle.fill" : "circle")
                        .font(.title3)
                        .foregroundStyle(selectedIDs.contains(project.id) ? LSTheme.teal : Color.lsSecondaryText)
                        .frame(width: 44)
                    projectCard(project)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        } else if reorderMode {
            HStack(spacing: 12) {
                projectCard(project)
                VStack(spacing: 8) {
                    Button {
                        projectStore.move(id: project.id, offset: -1)
                    } label: {
                        Image(systemName: "chevron.up.circle.fill").font(.title2)
                            .frame(width: 44, height: 44)
                            .contentShape(Rectangle())
                    }
                    Button {
                        projectStore.move(id: project.id, offset: 1)
                    } label: {
                        Image(systemName: "chevron.down.circle.fill").font(.title2)
                            .frame(width: 44, height: 44)
                            .contentShape(Rectangle())
                    }
                }
                .foregroundStyle(LSTheme.teal)
            }
        } else {
            NavigationLink {
                ProjectDetailView(project: project)
            } label: {
                projectCard(project)
            }
            .buttonStyle(.plain)
            .contextMenu {
                ShareLink(item: ShareExport.friendlyURL(source: project.fileURL, displayName: project.title)) {
                    Label("分享 IPA", systemImage: "square.and.arrow.up")
                }
                Button {
                    renameText = project.title
                    renaming = project
                } label: {
                    Label("重命名", systemImage: "pencil")
                }
                Divider()
                Button(role: .destructive) {
                    pendingDelete = project
                } label: {
                    Label("删除", systemImage: "trash")
                }
            }
        }
    }

    private func projectCard(_ project: ProjectRecord) -> some View {
        HStack(spacing: 14) {
            ProjectIconView(iconURL: project.iconURL, appName: project.title, size: 56)
            VStack(alignment: .leading, spacing: 3) {
                Text(project.title)
                    .font(.headline)
                    .foregroundStyle(Color.primary)
                    .lineLimit(1)
                Text(project.bundleID)
                    .font(.caption.monospaced())
                    .foregroundStyle(Color.lsSecondaryText)
                    .lineLimit(1)
                HStack(spacing: 6) {
                    GlassPill(text: "v\(project.version)", tint: LSTheme.indigo)
                    if let record = signedRecord(project) {
                        GlassPill(text: "已签名 · \(record.remainingText)", tint: LSTheme.mint)
                    }
                }
            }
            Spacer(minLength: 0)
            VStack(alignment: .trailing, spacing: 3) {
                Text(byteString(project.size))
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(Color.lsSecondaryText)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                if !selectionMode && !reorderMode {
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Color.lsSecondaryText)
                }
            }
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
        .contentShape(RoundedRectangle(cornerRadius: LSTheme.cornerL, style: .continuous))
    }

    private func signedRecord(_ project: ProjectRecord) -> SignedAppRecord? {
        if let byPath = store.records.first(where: { $0.originalIPAPath == project.fileURL.path }) {
            return byPath
        }
        // Bundle ID 兜底只在该 ID 只有一个项目时用：重复项目（如迁移出的多份
        // 漫画坞）共用同一 ID 时，兜底会让每份都挂上「已签名」标记。
        guard projectStore.projects.filter({ $0.bundleID == project.bundleID }).count == 1 else { return nil }
        return store.records.first { $0.bundleID == project.bundleID }
    }


    private var header: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("项目")
                .font(.largeTitle.weight(.bold))
            Text("导入的 IPA，点开即可签名安装")
                .font(.subheadline)
                .foregroundStyle(Color.lsSecondaryText)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.top, 6)
    }

    private var emptyCard: some View {
        VStack(spacing: 10) {
            Image(systemName: "shippingbox")
                .font(.largeTitle)
                .foregroundStyle(Color.lsSecondaryText)
            Text("还没有项目")
                .font(.headline)
            Text("点右上角 + 导入 IPA，支持系统文件和链接。")
                .font(.subheadline)
                .foregroundStyle(Color.lsSecondaryText)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private func statusCard(_ status: String, isError: Bool) -> some View {
        HStack(spacing: 10) {
            if projectStore.isImporting {
                ProgressView()
            } else {
                Image(systemName: isError ? "exclamationmark.triangle.fill" : "info.circle.fill")
                    .foregroundStyle(isError ? LSTheme.rose : LSTheme.indigo)
            }
            Text(status)
                .font(.subheadline)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            if isError && !projectStore.isImporting {
                Button {
                    projectStore.clearLastError()
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(Color.lsSecondaryText)
                        .frame(width: 44, height: 44)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("关闭提示")
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .glassCard(cornerRadius: LSTheme.cornerM)
    }

    private func byteString(_ bytes: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
    }
}


/// 项目页的弹窗集合（独立修饰器，避免单表达式类型检查超时）。
private struct ProjectDialogs: ViewModifier {
    let projectStore: ProjectStore
    @Binding var showURLImport: Bool
    @Binding var importURLText: String
    @Binding var renaming: ProjectRecord?
    @Binding var renameText: String
    @Binding var pendingDelete: ProjectRecord?
    @Binding var showClearAllConfirm: Bool

    func body(content: Content) -> some View {
        content
            .alert("输入链接", isPresented: $showURLImport) {
                TextField("https://…/app.ipa", text: $importURLText)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Button("取消", role: .cancel) { importURLText = "" }
                Button("导入") {
                    let text = importURLText
                    importURLText = ""
                    Task { await projectStore.importFromURL(text) }
                }
            } message: {
                Text("粘贴 IPA 直链，下载完成后自动加入项目。")
            }
            .alert("重命名", isPresented: Binding(get: { renaming != nil }, set: { if !$0 { renaming = nil } })) {
                TextField("项目名称", text: $renameText)
                Button("取消", role: .cancel) { renaming = nil }
                Button("保存") {
                    if let renaming { projectStore.rename(id: renaming.id, title: renameText) }
                    renaming = nil
                }
            } message: {
                Text("只改项目列表里的显示名，不改 IPA 本身。")
            }
            .confirmationDialog("删除这个项目？",
                                isPresented: Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } }),
                                titleVisibility: .visible) {
                Button("删除", role: .destructive) {
                    if let pendingDelete { projectStore.delete(pendingDelete) }
                    pendingDelete = nil
                }
                Button("取消", role: .cancel) { pendingDelete = nil }
            } message: {
                Text("导入的 IPA 文件会一并删除。已签名记录保留，续签将改用已签名包；重新导入同一 IPA 后续签会自动指回新文件。")
            }
            .confirmationDialog("清空所有项目？", isPresented: $showClearAllConfirm, titleVisibility: .visible) {
                Button("清空", role: .destructive) { projectStore.deleteAll() }
                Button("取消", role: .cancel) {}
            } message: {
                Text("全部导入的 IPA 会被删除。已签名记录保留，续签将改用已签名包；重新导入同一 IPA 后续签会自动指回新文件。")
            }
    }
}
