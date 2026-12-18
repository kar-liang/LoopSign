import SwiftUI
import UniformTypeIdentifiers

/// UIKit 文档选择器，独立模态呈现。
/// 2026-12-18 真机两轮「点 IPA 无反应」：SwiftUI fileImporter 与
/// 嵌在 sheet 里的 UIKit 选择器都点不动。文档选择器设计为独立模态
/// 呈现，这里从顶层控制器 present，并给呈现/选中/取消加日志埋点，
/// 失败时运行日志能定位卡在哪一步。
struct DocumentPickerPresenter: UIViewControllerRepresentable {
    enum Mode: Identifiable {
        case ipa
        case folder

        var id: String { self == .ipa ? "ipa" : "folder" }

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

    @Binding var mode: Mode?
    var onPick: (Mode, URL) -> Void

    func makeUIViewController(context: Context) -> UIViewController {
        let host = UIViewController()
        host.view.backgroundColor = .clear
        host.view.isUserInteractionEnabled = false
        return host
    }

    func updateUIViewController(_ host: UIViewController, context: Context) {
        guard let mode, !context.coordinator.isPresenting else { return }
        context.coordinator.present(mode: mode, from: host)
    }

    func makeCoordinator() -> Coordinator {
        Coordinator(onPick: onPick, onFinish: { mode = nil })
    }

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        private let onPick: (Mode, URL) -> Void
        private let onFinish: () -> Void
        private(set) var isPresenting = false
        private var currentMode: Mode?

        init(onPick: @escaping (Mode, URL) -> Void, onFinish: @escaping () -> Void) {
            self.onPick = onPick
            self.onFinish = onFinish
        }

        func present(mode: Mode, from host: UIViewController) {
            isPresenting = true
            currentMode = mode
            let picker = UIDocumentPickerViewController(forOpeningContentTypes: mode.contentTypes, asCopy: false)
            picker.delegate = self
            picker.allowsMultipleSelection = false
            picker.shouldShowFileExtensions = true
            picker.modalPresentationStyle = .fullScreen
            AppLog.info("import", "文档选择器呈现：\(mode.logName)")
            DispatchQueue.main.async {
                host.present(picker, animated: true)
            }
        }

        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            let mode = currentMode
            finish(controller)
            guard let mode, let url = urls.first else {
                AppLog.info("import", "文档选择器返回空结果")
                return
            }
            AppLog.info("import", "文档选择器选中：\(url.lastPathComponent)")
            onPick(mode, url)
        }

        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            AppLog.info("import", "文档选择器已取消")
            finish(controller)
        }

        private func finish(_ controller: UIDocumentPickerViewController) {
            isPresenting = false
            currentMode = nil
            controller.dismiss(animated: true)
            onFinish()
        }
    }
}

extension UTType {
    /// IPA 归档类型，声明在 Info.plist 的 UTImportedTypeDeclarations。
    static var ipaArchive: UTType {
        UTType(importedAs: "com.apple.itunes.ipa", conformingTo: .archive)
    }
}
