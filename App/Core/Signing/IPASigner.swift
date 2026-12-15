import Foundation

/// 签名素材：开发证书 PEM + 私钥 PEM + 描述文件（+ 可选 entitlements）。
struct SigningMaterials {
    var certificatePEM: String
    var privateKeyPEM: String
    var provisioningProfile: ProvisioningProfile
    var entitlementsPlist: Data?
}

struct SigningOptions {
    var bundleIDOverride: String?
    var displayNameOverride: String?
    var injectDylibPaths: [String] = []
    var removeExtensions: Bool = false
    var injectIntoExtensions: Bool = false
    var force: Bool = true
}

struct SigningRequest {
    let inputURL: URL
    let outputURL: URL
    let materials: SigningMaterials
    let options: SigningOptions
}

enum SigningError: LocalizedError {
    case invalidInput(String)
    case engineUnavailable(String)
    case failed(String)

    var errorDescription: String? {
        switch self {
        case .invalidInput(let message): return message
        case .engineUnavailable(let message): return "签名引擎不可用：\(message)"
        case .failed(let message): return "签名失败：\(message)"
        }
    }
}

protocol IPASigning {
    func sign(_ request: SigningRequest) async throws -> URL
}

/// 基于 zsign（libzsign.a + ZSignGlue）的 IPA 重签名实现。
final class ZSignSigner: IPASigning {

    private enum Flag {
        static let force: Int32 = 1
        static let removeExtensions: Int32 = 2
        static let sha256Only: Int32 = 4
        static let injectExtensions: Int32 = 8
        static let removeProvision: Int32 = 16
    }

    func sign(_ request: SigningRequest) async throws -> URL {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<URL, Error>) in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let output = try Self.run(request)
                    continuation.resume(returning: output)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private static func run(_ request: SigningRequest) throws -> URL {
        let fileManager = FileManager.default
        guard fileManager.fileExists(atPath: request.inputURL.path) else {
            throw SigningError.invalidInput("找不到待签名的 IPA：\(request.inputURL.lastPathComponent)")
        }

        let workDirectory = fileManager.temporaryDirectory.appendingPathComponent("loopsign-sign-\(UUID().uuidString)", isDirectory: true)
        try fileManager.createDirectory(at: workDirectory, withIntermediateDirectories: true)
        defer { try? fileManager.removeItem(at: workDirectory) }

        let certificateURL = workDirectory.appendingPathComponent("cert.pem")
        let privateKeyURL = workDirectory.appendingPathComponent("key.pem")
        let profileURL = workDirectory.appendingPathComponent("embedded.mobileprovision")
        try Data(request.materials.certificatePEM.utf8).write(to: certificateURL)
        try Data(request.materials.privateKeyPEM.utf8).write(to: privateKeyURL)
        try request.materials.provisioningProfile.rawData.write(to: profileURL)

        var entitlementsURL: URL?
        if let entitlements = request.materials.entitlementsPlist {
            let url = workDirectory.appendingPathComponent("entitlements.plist")
            try entitlements.write(to: url)
            entitlementsURL = url
        }

        try fileManager.createDirectory(at: request.outputURL.deletingLastPathComponent(), withIntermediateDirectories: true)

        var flags: Int32 = Flag.sha256Only
        if request.options.force { flags |= Flag.force }
        if request.options.removeExtensions { flags |= Flag.removeExtensions }
        if request.options.injectIntoExtensions { flags |= Flag.injectExtensions }

        var allocated: [UnsafeMutablePointer<CChar>] = []
        func cString(_ value: String?) -> UnsafePointer<CChar>? {
            guard let value, !value.isEmpty else { return nil }
            guard let pointer = strdup(value) else { return nil }
            allocated.append(pointer)
            return UnsafePointer(pointer)
        }
        defer { allocated.forEach { free($0) } }

        let inputPointer = cString(request.inputURL.path)
        let outputPointer = cString(request.outputURL.path)
        let certPointer = cString(certificateURL.path)
        let keyPointer = cString(privateKeyURL.path)
        let profilePointer = cString(profileURL.path)
        let entitlementsPointer = cString(entitlementsURL?.path)
        let bundleIDPointer = cString(request.options.bundleIDOverride)
        let displayNamePointer = cString(request.options.displayNameOverride)
        let dylibPointer = cString(request.options.injectDylibPaths.joined(separator: ","))

        var errorBuffer = [CChar](repeating: 0, count: 1024)
        let code = LSZSignRun(inputPointer,
                              outputPointer,
                              certPointer,
                              keyPointer,
                              profilePointer,
                              entitlementsPointer,
                              bundleIDPointer,
                              displayNamePointer,
                              dylibPointer,
                              flags,
                              &errorBuffer,
                              errorBuffer.count)

        guard code == 0 else {
            let message = String(cString: errorBuffer)
            if message.contains("桩库") {
                throw SigningError.engineUnavailable(message)
            }
            throw SigningError.failed(message.isEmpty ? "zsign 返回错误码 \(code)" : message)
        }
        return request.outputURL
    }
}
