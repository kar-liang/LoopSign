import SwiftUI
import UniformTypeIdentifiers

/// UIKit 文档选择器：替代 SwiftUI fileImporter。
/// 签名页原有两个 fileImporter（选 IPA + 选文件夹）互相干扰，
/// 且动态生成的 ipa 类型让文件不可选（2026-12-18 真机：点 IPA 无反应）。
/// 这里统一走 UIDocumentPickerViewController，类型用 Info.plist
/// UTImportedTypeDeclarations 声明的 com.apple.itunes.ipa。
struct DocumentPicker: UIViewControllerRepresentable {
    enum Mode: Identifiable {
        case ipa
        case folder

        var id: String { self == .ipa ? "ipa" : "folder" }

        var contentTypes: [UTType] {
            switch self {
            case .ipa:
                return [UTType.ipaArchive, .archive, .data]
            case .folder:
                return [.folder]
            }
        }
    }

    let mode: Mode
    var onPick: (URL) -> Void
    var onCancel: () -> Void = {}

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: mode.contentTypes, asCopy: false)
        picker.delegate = context.coordinator
        picker.allowsMultipleSelection = false
        picker.shouldShowFileExtensions = true
        return picker
    }

    func updateUIViewController(_ uiViewController: UIDocumentPickerViewController, context: Context) {}

    func makeCoordinator() -> Coordinator {
        Coordinator(onPick: onPick, onCancel: onCancel)
    }

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        private let onPick: (URL) -> Void
        private let onCancel: () -> Void

        init(onPick: @escaping (URL) -> Void, onCancel: @escaping () -> Void) {
            self.onPick = onPick
            self.onCancel = onCancel
        }

        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            guard let url = urls.first else {
                onCancel()
                return
            }
            onPick(url)
        }

        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            onCancel()
        }
    }
}

extension UTType {
    /// IPA 归档类型，声明在 Info.plist 的 UTImportedTypeDeclarations。
    static var ipaArchive: UTType {
        UTType(importedAs: "com.apple.itunes.ipa", conformingTo: .archive)
    }
}
