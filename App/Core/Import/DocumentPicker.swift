import UIKit
import UniformTypeIdentifiers

/// 文档选择器常驻服务。
/// 2026-12-18 真机日志：选择器呈现两次但选中/取消回调全无——代理挂在
/// SwiftUI 协调器上，界面重绘时协调器被重建、旧代理释放，选择器成了
/// 没人接话的空壳。这里改由单例持有代理，从窗口顶层控制器呈现，
/// 生命周期与界面重绘无关。
@MainActor
final class DocumentPickerService: NSObject, UIDocumentPickerDelegate {
    static let shared = DocumentPickerService()

    enum Mode {
        case ipa
        case folder

        var contentTypes: [UTType] {
            switch self {
            case .ipa:
                // public.data 打底保证所有文件可点，导入时再校验 .ipa 后缀。
                return [UTType.ipaArchive, .archive, .data]
            case .folder:
                return [.folder]
            }
        }

        var logName: String { self == .ipa ? "IPA" : "文件夹" }
    }

    private var onPick: ((Mode, URL) -> Void)?
    private var currentMode: Mode?
    private var picker: UIDocumentPickerViewController?

    private override init() { super.init() }

    func present(mode: Mode, onPick: @escaping (Mode, URL) -> Void) {
        guard picker == nil else {
            AppLog.info("import", "文档选择器已在呈现，忽略重复请求")
            return
        }
        guard let top = Self.topViewController() else {
            AppLog.error("import", "文档选择器呈现失败：找不到顶层控制器")
            return
        }
        self.onPick = onPick
        currentMode = mode
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: mode.contentTypes, asCopy: false)
        picker.delegate = self
        picker.allowsMultipleSelection = false
        picker.shouldShowFileExtensions = true
        picker.modalPresentationStyle = .fullScreen
        self.picker = picker
        AppLog.info("import", "文档选择器呈现：\(mode.logName)")
        top.present(picker, animated: true)
    }

    func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
        let mode = currentMode
        let handler = onPick
        cleanup(controller)
        guard let mode, let url = urls.first else {
            AppLog.info("import", "文档选择器返回空结果")
            return
        }
        AppLog.info("import", "文档选择器选中：\(url.lastPathComponent)")
        handler?(mode, url)
    }

    func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
        AppLog.info("import", "文档选择器已取消")
        cleanup(controller)
    }

    private func cleanup(_ controller: UIDocumentPickerViewController) {
        picker = nil
        currentMode = nil
        onPick = nil
        controller.dismiss(animated: true)
    }

    private static func topViewController() -> UIViewController? {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        let window = scenes.flatMap(\.windows).first { $0.isKeyWindow } ?? scenes.flatMap(\.windows).first
        var top = window?.rootViewController
        while let presented = top?.presentedViewController {
            top = presented
        }
        return top
    }
}

extension UTType {
    /// IPA 归档类型，声明在 Info.plist 的 UTImportedTypeDeclarations。
    static var ipaArchive: UTType {
        UTType(importedAs: "com.apple.itunes.ipa", conformingTo: .archive)
    }
}
