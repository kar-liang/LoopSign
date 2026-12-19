import SwiftUI

/// 「项目」页：导入过的 IPA 列表。右上角「+」展开导入方式，
/// 点卡片进详情签名安装，左滑删除。
struct ProjectsView: View {
    @Environment(AppModel.self) private var model
    @Environment(ProjectStore.self) private var projectStore
    @Environment(AppStore.self) private var store

    @State private var showURLImport = false
    @State private var urlText = ""
    @State private var showFolderSheet = false
    @State private var pendingDelete: ProjectRecord?

    private var folderLibrary: FolderLibrary { model.folderLibrary }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: LSTheme.stackSpacing) {
                    header
                    importStatusCard
                    if projectStore.projects.isEmpty {
                        emptyCard
                    } else {
                        ForEach(projectStore.projects) { project in
                            NavigationLink(value: project.id) {
                                projectCard(project)
                            }
                            .buttonStyle(.plain)
                            .contextMenu {
                                Button(role: .destructive) {
                                    pendingDelete = project
                                } label: {
                                    Label("删除项目", systemImage: "trash")
                                }
                            }
                        }
                    }
                }
                .padding(.horizontal, LSTheme.pagePadding)
                .padding(.top, 8)
                .padding(.bottom, 120)
            }
            .scrollIndicators(.hidden)
            .navigationDestination(for: UUID.self) { id in
                if let project = projectStore.project(id: id) {
                    ProjectDetailView(project: project)
                }
            }
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        Button {
                            presentPicker(.ipa)
                        } label: {
                            Label("系统文件", systemImage: "doc.badge.plus")
                        }
                        Button {
                            if folderLibrary.hasFolder {
                                showFolderSheet = true
                            } else {
                                presentPicker(.folder)
                            }
                        } label: {
                            Label("从文件管理器选择", systemImage: "folder")
                        }
                        Button {
                            urlText = ""
                            showURLImport = true
                        } label: {
                            Label("输入链接", systemImage: "link.badge.plus")
                        }
                    } label: {
                        Image(systemName: "plus")
                            .font(.system(size: 17, weight: .semibold))
                    }
                }
            }
            .alert("输入链接", isPresented: $showURLImport) {
                TextField("https://…/app.ipa", text: $urlText)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Button("下载并导入") {
                    let text = urlText
                    Task { await projectStore.importFromURL(text) }
                }
                Button("取消", role: .cancel) {}
            } message: {
                Text("粘贴 IPA 的直链，下载后自动导入为项目。")
            }
            .alert("删除项目", isPresented: Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } })) {
                Button("删除", role: .destructive) {
                    if let project = pendingDelete { projectStore.delete(project) }
                    pendingDelete = nil
                }
                Button("取消", role: .cancel) { pendingDelete = nil }
            } message: {
                Text("将删除导入的 IPA 文件。已签名的应用记录不受影响，但之后续签需要重新导入。")
            }
            .sheet(isPresented: $showFolderSheet) {
                FolderImportSheet { entry in
                    showFolderSheet = false
                    Task {
                        await folderLibrary.withFolderAccess {
                            await projectStore.importIPA(from: entry.url, sourceKind: .folder)
                        }
                    }
                }
            }
            .onAppear {
                Task { await folderLibrary.refresh() }
            }
        }
    }

    // MARK: - Header

    private var header: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("项目")
                    .font(.system(size: 32, weight: .bold, design: .rounded))
                Text("导入的 IPA，点开即可签名安装")
                    .font(.subheadline)
                    .foregroundStyle(Color.lsSecondaryText)
            }
            Spacer()
        }
        .padding(.top, 6)
    }

    @ViewBuilder
    private var importStatusCard: some View {
        if projectStore.isImporting {
            HStack(spacing: 10) {
                ProgressView().controlSize(.small)
                Text(projectStore.importStatus ?? "正在导入…")
                    .font(.footnote)
                    .foregroundStyle(Color.lsSecondaryText)
                Spacer()
            }
            .padding(LSTheme.cardPadding)
            .glassCard(cornerRadius: LSTheme.cornerL)
        } else if let error = projectStore.lastError {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(LSTheme.rose)
                Text(error)
                    .font(.footnote)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                Button {
                    projectStore.lastError = nil
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(Color.lsSecondaryText)
                }
            }
            .padding(LSTheme.cardPadding)
            .glassCard(cornerRadius: LSTheme.cornerL, tint: LSTheme.rose.opacity(0.12))
        }
    }

    private var emptyCard: some View {
        VStack(spacing: 12) {
            GlassIconBadge(systemImage: "shippingbox.fill", tint: LSTheme.teal, size: 52)
            Text("还没有项目")
                .font(.headline)
            Text("点右上角「+」导入 IPA：系统文件、文件管理器文件夹，或粘贴下载链接。也可以在「文件」App 里选「用回环签打开」。")
                .font(.footnote)
                .foregroundStyle(Color.lsSecondaryText)
                .multilineTextAlignment(.center)
            GlassProminentButton(title: "导入 IPA", systemImage: "plus", tint: LSTheme.teal) {
                presentPicker(.ipa)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private func projectCard(_ project: ProjectRecord) -> some View {
        let signed = store.records.first { $0.bundleID == project.bundleID }
        return VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                ProjectIconView(iconURL: project.iconURL, appName: project.appName)
                VStack(alignment: .leading, spacing: 2) {
                    Text(project.appName)
                        .font(.headline)
                        .lineLimit(1)
                    Text(project.bundleID)
                        .font(.caption2.monospaced())
                        .foregroundStyle(Color.lsSecondaryText)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.caption)
                    .foregroundStyle(Color.lsSecondaryText)
            }
            HStack(spacing: 8) {
                GlassPill(text: project.versionText, systemImage: nil, tint: LSTheme.indigo)
                GlassPill(text: "插件 \(project.pluginCount)", systemImage: nil, tint: LSTheme.teal)
                if project.hasWatchApp {
                    GlassPill(text: "Watch", systemImage: "applewatch", tint: LSTheme.amber)
                }
                if let signed {
                    GlassPill(text: signed.status == .expired ? "已过期" : "已签名 · \(signed.remainingText)",
                              systemImage: "checkmark.seal.fill",
                              tint: signed.status == .expired ? LSTheme.rose : LSTheme.mint)
                }
                Spacer()
                Text(project.sizeText)
                    .font(.caption2)
                    .foregroundStyle(Color.lsSecondaryText)
            }
        }
        .padding(LSTheme.cardPadding)
        .glassCard(cornerRadius: LSTheme.cornerL)
    }

    private func presentPicker(_ mode: DocumentPickerService.Mode) {
        DocumentPickerService.shared.present(mode: mode) { pickedMode, url in
            switch pickedMode {
            case .ipa:
                Task { await projectStore.importIPA(from: url, sourceKind: .file) }
            case .folder:
                Task {
                    await folderLibrary.pickFolder(url: url)
                    showFolderSheet = true
                }
            }
        }
    }
}

/// 文件管理器文件夹里的 IPA 列表，点选导入为项目。
struct FolderImportSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let onPick: (FolderLibrary.Entry) -> Void

    private var folderLibrary: FolderLibrary { model.folderLibrary }

    var body: some View {
        NavigationStack {
            List {
                if folderLibrary.isLoading {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("正在扫描文件夹…")
                    }
                } else if folderLibrary.entries.isEmpty {
                    Text("文件夹里还没有 IPA。把安装包放进去后点刷新。")
                        .foregroundStyle(Color.lsSecondaryText)
                } else {
                    ForEach(folderLibrary.entries) { entry in
                        Button {
                            onPick(entry)
                        } label: {
                            HStack(spacing: 10) {
                                Image(systemName: "shippingbox.fill")
                                    .foregroundStyle(LSTheme.teal)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(entry.name)
                                        .font(.footnote.weight(.medium))
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                    Text(entry.sizeText)
                                        .font(.caption2)
                                        .foregroundStyle(Color.lsSecondaryText)
                                }
                                Spacer()
                            }
                        }
                    }
                }
            }
            .navigationTitle(folderLibrary.folderName ?? "文件夹")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("完成") { dismiss() }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        Task { await folderLibrary.refresh() }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                }
            }
            .task { await folderLibrary.refresh() }
        }
    }
}
