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
                // 选择器按全系统注册表给文件判定类型：.ipa 的首选类型未必是
                // 本 App 的导出类型（设备上装有其他签名工具时尤其如此），
                // 只请求自有类型会让全部文件变灰（2026-12-18 真机实测）。
                // 对照 Feather：请求 UTType(filenameExtension:) 得到的首选类型，
                // 再叠加自有导出类型与 public.data 兜底，选中后校验后缀。
                var types: [UTType] = []
                if let preferred = UTType(filenameExtension: "ipa") {
                    types.append(preferred)
                }
                if !types.contains(UTType.ipaArchive) {
                    types.append(UTType.ipaArchive)
                }
                types.append(.data)
                return types
            case .folder:
                return [.folder]
            }
        }

        /// IPA 用 asCopy（选择器把文件复制进沙盒，拿到的是本地 URL）；
        /// 文件夹必须原地引用才能存书签。
        var asCopy: Bool { self == .ipa }

        var allowsMultipleSelection: Bool { self == .ipa }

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
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: mode.contentTypes, asCopy: mode.asCopy)
        picker.delegate = self
        picker.allowsMultipleSelection = mode.allowsMultipleSelection
        picker.shouldShowFileExtensions = true
        picker.modalPresentationStyle = .fullScreen
        self.picker = picker
        AppLog.info("import", "文档选择器呈现：\(mode.logName)（类型 \(mode.contentTypes.map(\.identifier).joined(separator: ","))）")
        top.present(picker, animated: true)
    }

    func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
        let mode = currentMode
        let handler = onPick
        cleanup(controller)
        guard let mode, !urls.isEmpty else {
            AppLog.info("import", "文档选择器返回空结果")
            return
        }
        AppLog.info("import", "文档选择器选中 \(urls.count) 个文件")
        for url in urls {
            handler?(mode, url)
        }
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
    /// IPA 归档类型，声明在 Info.plist 的 UTExportedTypeDeclarations
    /// （自有类型 com.loopsign.ipa，归属系统类型 com.apple.itunes.ipa）。
    /// 对照 Feather 的做法：系统类型不能由 App 用 UTImportedTypeDeclarations
    /// 重声明——重声明会毒化类型匹配，选择器里文件会被判定不可选。
    static var ipaArchive: UTType {
        UTType(exportedAs: "com.loopsign.ipa", conformingTo: .data)
    }
}
