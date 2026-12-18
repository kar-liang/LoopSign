import CryptoKit
import Foundation
import Observation
import Security

/// 本机保存的 ID 签身份：开发证书 PEM + 对应私钥（钥匙串）+ 团队信息。
struct SigningIdentity: Codable, Equatable {
    var appleID: String
    var teamID: String
    var serialNumber: String
    var certificatePEM: String
    var expirationDate: Date?
    var keyTag: String
}

enum IdentityError: LocalizedError {
    case certificateMissing
    case keyMissing

    var errorDescription: String? {
        switch self {
        case .certificateMissing: return "Apple 未返回开发证书内容。"
        case .keyMissing: return "钥匙串里找不到对应的签名私钥。"
        }
    }
}

/// 身份管理：确保当前 Apple ID 拥有可用的开发证书与私钥（免费账号证书有效期一年，可复用）。
@MainActor
@Observable
final class SigningIdentityService {
    private let keychainService = "com.loopsign.identity"
    private(set) var lastError: String?

    func load(appleID: String) -> SigningIdentity? {
        guard let data = KeychainStore.get(service: keychainService, account: "identity.\(appleID)") else { return nil }
        return try? JSONDecoder().decode(SigningIdentity.self, from: data)
    }

    func privateKeyPEM(appleID: String) -> String? {
        guard let data = KeychainStore.get(service: keychainService, account: "key.\(appleID)") else { return nil }
        return String(data: data, encoding: .utf8)
    }

    /// 复用未过期的证书；否则生成新密钥并提交 CSR 换取新证书。
    func ensureIdentity(appleID: String,
                        teamID: String,
                        developer: DeveloperServicesClient,
                        forceNew: Bool = false) async throws -> SigningIdentity {
        if !forceNew,
           let existing = load(appleID: appleID),
           existing.teamID == teamID,
           (existing.expirationDate ?? .distantFuture) > Date().addingTimeInterval(7 * 86400),
           privateKeyPEM(appleID: appleID) != nil {
            return existing
        }

        let keyTag = "com.loopsign.signing.\(appleID)"
        let (key, keyPEM) = try CSRBuilder.loadOrCreateKey(tag: keyTag, label: "LoopSign ID签密钥")

        // 先查证书列表：上一次 CSR 可能已在 Apple 侧建好证书、只是响应没解析
        // 出内容（0.1.27 实测）。本机私钥是按 tag 持久化的同一把，按公钥匹配
        // 到已有证书就直接复用，不再提交 CSR（重复提交会被 Apple 以 7460 拒绝）。
        if let publicDER = try? CSRBuilder.publicKeyDER(of: key),
           let reused = try? await Self.matchingCertificate(developer: developer, teamID: teamID, publicKeyDER: publicDER),
           let der = reused.certificateContent {
            AppLog.info("identity", "复用 Apple 侧已有开发证书（公钥与本机私钥匹配，serial \(reused.serialNumber)）")
            return try persist(certificate: reused, der: der, appleID: appleID, teamID: teamID, keyTag: keyTag, keyPEM: keyPEM)
        }

        let csr = try CSRBuilder.makeCSR(privateKey: key, commonName: "LoopSign \(appleID)")
        let certificate: DeveloperCertificate
        do {
            certificate = try await developer.submitCSR(teamID: teamID,
                                                        csrPEM: csr,
                                                        machineId: Self.stableMachineID(appleID: appleID, teamID: teamID),
                                                        machineName: "LoopSign")
        } catch let AppleAuthError.server(code, _) where code == 7460 {
            // 7460：已有当前证书或待处理请求。证书可能刚签发、列表还没刷到，
            // 再查一次按公钥找回；仍没有则给出可重试的明确报错。
            AppLog.warn("identity", "submitCSR 返回 7460（已有证书/待处理请求），回退证书列表按公钥匹配")
            if let publicDER = try? CSRBuilder.publicKeyDER(of: key),
               let reused = try? await Self.matchingCertificate(developer: developer, teamID: teamID, publicKeyDER: publicDER),
               let der = reused.certificateContent {
                return try persist(certificate: reused, der: der, appleID: appleID, teamID: teamID, keyTag: keyTag, keyPEM: keyPEM)
            }
            throw AppleAuthError.protocolError("Apple 已有开发证书或待处理请求，但证书列表中没有与本机私钥匹配的证书，稍后重试")
        }
        guard let der = certificate.certificateContent else { throw IdentityError.certificateMissing }
        return try persist(certificate: certificate, der: der, appleID: appleID, teamID: teamID, keyTag: keyTag, keyPEM: keyPEM)
    }

    private func persist(certificate: DeveloperCertificate, der: Data, appleID: String, teamID: String, keyTag: String, keyPEM: String) throws -> SigningIdentity {
        let identity = SigningIdentity(appleID: appleID,
                                       teamID: teamID,
                                       serialNumber: certificate.serialNumber,
                                       certificatePEM: Self.pem(der, title: "CERTIFICATE"),
                                       expirationDate: certificate.expirationDate,
                                       keyTag: keyTag)
        // 保存失败必须抛错：静默吞掉会让下一次 ensureIdentity 再提交 CSR
        // 新建一张证书，反复重试烧光免费账号的证书名额。
        let data = try JSONEncoder().encode(identity)
        try KeychainStore.set(data, service: keychainService, account: "identity.\(appleID)")
        try KeychainStore.set(Data(keyPEM.utf8), service: keychainService, account: "key.\(appleID)")
        lastError = nil
        return identity
    }

    /// 在团队证书列表中找公钥与本机私钥匹配的证书。
    nonisolated static func matchingCertificate(developer: DeveloperServicesClient, teamID: String, publicKeyDER: Data) async throws -> DeveloperCertificate? {
        let certificates = try await developer.listCertificates(teamID: teamID)
        if let match = certificates.first(where: { cert in
            guard let der = cert.certificateContent else { return false }
            return certificateMatches(certDER: der, publicKeyDER: publicKeyDER)
        }) {
            return match
        }
        let summary = certificates.map { "\($0.serialNumber.prefix(8))…(\($0.certificateContent == nil ? "无内容" : "有内容"))" }.joined(separator: ", ")
        AppLog.warn("identity", "证书列表无公钥匹配项（共 \(certificates.count) 张：\(summary)）")
        return nil
    }

    /// 证书公钥（PKCS#1 DER）是否与给定公钥 DER 一致。
    nonisolated static func certificateMatches(certDER: Data, publicKeyDER: Data) -> Bool {
        guard let cert = SecCertificateCreateWithData(nil, certDER as CFData),
              let key = SecCertificateCopyKey(cert) else { return false }
        var error: Unmanaged<CFError>?
        guard let der = SecKeyCopyExternalRepresentation(key, &error) as Data? else { return false }
        return der == publicKeyDER
    }

    func forget(appleID: String) {
        KeychainStore.delete(service: keychainService, account: "identity.\(appleID)")
        KeychainStore.delete(service: keychainService, account: "key.\(appleID)")
        CSRBuilder.deleteKey(tag: "com.loopsign.signing.\(appleID)")
    }

    /// 同一 Apple ID + 团队固定不变的 machineId（SHA256 前 16 字节拼 UUID）。
    nonisolated static func stableMachineID(appleID: String, teamID: String) -> String {
        let digest = SHA256.hash(data: Data("LoopSign|\(appleID.lowercased())|\(teamID)".utf8))
        var bytes = Array(digest.prefix(16))
        bytes[6] = (bytes[6] & 0x0F) | 0x40
        bytes[8] = (bytes[8] & 0x3F) | 0x80
        let uuid = UUID(uuid: (bytes[0], bytes[1], bytes[2], bytes[3],
                               bytes[4], bytes[5], bytes[6], bytes[7],
                               bytes[8], bytes[9], bytes[10], bytes[11],
                               bytes[12], bytes[13], bytes[14], bytes[15]))
        return uuid.uuidString
    }

    private static func pem(_ der: Data, title: String) -> String {
        let base64 = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN \(title)-----\n\(base64)\n-----END \(title)-----\n"
    }
}
