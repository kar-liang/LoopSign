import Foundation
import Observation

/// 签名页的状态与动作：导入 IPA、解析元信息、触发首次 ID 签。
@MainActor
@Observable
final class SignViewModel {
    var pickedIPAName: String?
    var pickedIPAURL: URL?
    var metadata: IPAMetadata?
    var importError: String?
    var isImporting = false
    var resultMessage: String?
    var resultSuccess = false
    var smsRequested = false

    private let importsDirectory = SharedContainer.rootURL.appendingPathComponent("Imports", isDirectory: true)

    /// 后台复制并读取外部文件，避免文件提供方或 ZIP 校验阻塞界面。
    func pickIPA(url: URL) async {
        guard url.pathExtension.lowercased() == "ipa" else {
            AppLog.warn("import", "导入被拒：不是 .ipa 文件（\(url.lastPathComponent)）")
            importError = "请选择 .ipa 文件"
            return
        }
        AppLog.info("import", "开始导入 IPA：\(url.lastPathComponent)")
        importError = nil
        resultMessage = nil
        isImporting = true
        defer { isImporting = false }

        do {
            let directory = importsDirectory
            let imported = try await Task.detached(priority: .userInitiated) {
                try IPAFileImport.copyAndInspect(from: url, to: directory)
            }.value
            AppLog.info("import", "IPA 导入成功：\(imported.fileName)")
            metadata = imported.metadata
            pickedIPAName = imported.fileName
            pickedIPAURL = imported.fileURL
        } catch {
            AppLog.error("import", "IPA 导入失败：\(error.localizedDescription)")
            metadata = nil
            pickedIPAName = nil
            pickedIPAURL = nil
            importError = error.localizedDescription
        }
    }

    func clearIPA() {
        metadata = nil
        pickedIPAName = nil
        pickedIPAURL = nil
        importError = nil
    }

    func startSign(account: AppleIDSession, engine: RenewalEngine, store: AppStore) async {
        guard let ipaURL = pickedIPAURL else {
            resultSuccess = false
            resultMessage = "请先导入一个 IPA。"
            return
        }
        guard let teamID = account.selectedTeam?.teamID ?? (account.selectedTeamID.isEmpty ? nil : account.selectedTeamID) else {
            resultSuccess = false
            resultMessage = "请先登录 Apple ID 并选择开发团队。"
            return
        }
        resultMessage = nil
        do {
            let record = try await engine.signAndInstall(ipaURL: ipaURL, appleID: account.account, teamID: teamID)
            resultSuccess = true
            resultMessage = "「\(record.name)」签名并安装完成，有效期至 \(RenewalEngine.dateText(record.profileExpiresAt))。"
            store.load()
        } catch {
            AppLog.error("renewal", "签名并安装失败：\(error.localizedDescription)")
            resultSuccess = false
            resultMessage = error.localizedDescription
        }
    }
}

private struct ImportedIPA: Sendable {
    let fileName: String
    let fileURL: URL
    let metadata: IPAMetadata
}

private enum IPAFileImportError: LocalizedError {
    case unsupportedFile
    case noImportedFile

    var errorDescription: String? {
        switch self {
        case .unsupportedFile: return "请选择扩展名为 .ipa 的安装包。"
        case .noImportedFile: return "没有读取到所选文件，请重试。"
        }
    }
}

private enum IPAFileImport {
    static func copyAndInspect(from source: URL, to directory: URL) throws -> ImportedIPA {
        guard source.pathExtension.lowercased() == "ipa" else {
            throw IPAFileImportError.unsupportedFile
        }

        let hasScopedAccess = source.startAccessingSecurityScopedResource()
        defer {
            if hasScopedAccess { source.stopAccessingSecurityScopedResource() }
        }

        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let fileName = source.lastPathComponent.replacingOccurrences(of: "/", with: "_")
        let destination = directory.appendingPathComponent("\(UUID().uuidString.prefix(8))-\(fileName)")
        var coordinationError: NSError?
        var copyError: Error?
        var imported: ImportedIPA?

        let coordinator = NSFileCoordinator(filePresenter: nil)
        coordinator.coordinate(readingItemAt: source, options: [], error: &coordinationError) { coordinatedURL in
            do {
                try FileManager.default.copyItem(at: coordinatedURL, to: destination)
                do {
                    let metadata = try IPAInspector.inspect(url: destination)
                    imported = ImportedIPA(fileName: fileName, fileURL: destination, metadata: metadata)
                } catch {
                    try? FileManager.default.removeItem(at: destination)
                    throw error
                }
            } catch {
                copyError = error
            }
        }

        if let coordinationError { throw coordinationError }
        if let copyError { throw copyError }
        guard let imported else { throw IPAFileImportError.noImportedFile }
        return imported
    }
}
