import Foundation

enum InstallError: LocalizedError {
    case loopbackNotConnected
    case pairingMissing
    case pairingUnsupported(String)
    case transport(String)
    case protocolError(String)
    case rejected(String)

    var errorDescription: String? {
        switch self {
        case .loopbackNotConnected: return "外部回环隧道未就绪：请先连接 LocalDevVPN（或 StosVPN），再重试。"
        case .pairingMissing: return "尚未导入本机配对文件。"
        case .pairingUnsupported(let reason): return "配对文件不可用：\(reason)"
        case .transport(let message): return "回环传输失败：\(message)"
        case .protocolError(let message): return "设备服务响应异常：\(message)"
        case .rejected(let message): return "设备拒绝安装：\(message)"
        }
    }
}

/// 安装通道抽象：后续可替换为 OTA / 其他传输，而续签引擎不关心具体实现。
protocol InstallService {
    /// 安装（或覆盖安装）已签名 IPA。progress 回报阶段文案（如「上传安装包 42%」），
    /// 在主线程调用，续签引擎直接写进界面进度。
    func install(ipaURL: URL, bundleID: String, progress: @escaping @MainActor (String) -> Void) async throws
}

extension InstallService {
    /// 无进度需求时的便捷入口。
    func install(ipaURL: URL, bundleID: String) async throws {
        try await install(ipaURL: ipaURL, bundleID: bundleID) { _ in }
    }
}
