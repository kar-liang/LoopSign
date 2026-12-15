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

    /// 把选中的 IPA 复制到 App Group 的 Imports 目录（原始文件可能位于临时沙盒），并读取元信息。
    func pickIPA(url: URL) {
        importError = nil
        resultMessage = nil
        isImporting = true
        defer { isImporting = false }

        do {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }

            try FileManager.default.createDirectory(at: importsDirectory, withIntermediateDirectories: true)
            let safeName = url.lastPathComponent.replacingOccurrences(of: "/", with: "_")
            let destination = importsDirectory.appendingPathComponent("\(UUID().uuidString.prefix(8))-\(safeName)")
            if FileManager.default.fileExists(atPath: destination.path) {
                try FileManager.default.removeItem(at: destination)
            }
            try FileManager.default.copyItem(at: url, to: destination)

            let inspected = try IPAInspector.inspect(url: destination)
            metadata = inspected
            pickedIPAName = safeName
            pickedIPAURL = destination
        } catch {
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
            resultSuccess = false
            resultMessage = error.localizedDescription
        }
    }
}
