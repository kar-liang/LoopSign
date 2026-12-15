import Foundation

// MARK: - Models

struct DeveloperTeam: Codable, Hashable, Sendable {
    let teamID: String
    let name: String
    let status: String?
    let type: String?
}

struct RegisteredDevice: Codable, Hashable, Sendable {
    let deviceNumber: String
    let deviceName: String
    let deviceID: String?
}

struct DeveloperCertificate: Codable, Hashable, Sendable {
    let name: String
    let serialNumber: String
    let certificateID: String?
    let machineName: String?
    let expirationDate: Date?
    let certificateContent: Data?
}

struct AppIDRecord: Codable, Hashable, Sendable {
    let appIDID: String
    let identifier: String
    let name: String
}

// MARK: - Client

/// Apple Developer Services（developerservices2）客户端。
///
/// 覆盖免费 Apple ID 签名需要的全部调用：
/// 列出团队 → 注册设备 UDID → 查询/提交开发证书 → 找到通配 App ID → 下载团队描述文件。
/// 所有请求都附带 anisette 头族 + GrandSlam 会话头；返回体为 XML plist。
/// 说明：Apple 的私有接口字段随系统版本演进，端点与参数集中在 `Endpoint` 与各方法里，便于按实测校准。
actor DeveloperServicesClient {

    enum Endpoint {
        static let base = "https://developerservices2.apple.com/services/v1"
    }

    private let session: AppleIDSessionToken
    private let anisette: AnisetteVault
    private let clientID: String

    init(session: AppleIDSessionToken, anisette: AnisetteVault, clientID: String) {
        self.session = session
        self.anisette = anisette
        self.clientID = clientID
    }

    // MARK: Teams

    func listTeams() async throws -> [DeveloperTeam] {
        let response = try await post(path: "listTeams", parameters: [:])
        let teams = response["teams"] as? [[String: Any]] ?? []
        return teams.compactMap { entry in
            guard let teamID = (entry["teamId"] as? String) ?? (entry["teamID"] as? String) else { return nil }
            return DeveloperTeam(teamID: teamID,
                                 name: entry["name"] as? String ?? teamID,
                                 status: entry["status"] as? String,
                                 type: entry["type"] as? String)
        }
    }

    // MARK: Devices

    func listDevices(teamID: String) async throws -> [RegisteredDevice] {
        let response = try await post(path: "\(teamID)/listDevices", parameters: [:])
        let devices = response["devices"] as? [[String: Any]] ?? []
        return devices.compactMap(Self.parseDevice)
    }

    @discardableResult
    func registerDevice(teamID: String, udid: String, name: String) async throws -> [RegisteredDevice] {
        let response = try await post(path: "\(teamID)/addDevice",
                                      parameters: ["deviceNumber": udid, "deviceName": name])
        let devices = response["devices"] as? [[String: Any]] ?? []
        if !devices.isEmpty { return devices.compactMap(Self.parseDevice) }
        return [RegisteredDevice(deviceNumber: udid, deviceName: name, deviceID: nil)]
    }

    // MARK: Certificates

    func listCertificates(teamID: String) async throws -> [DeveloperCertificate] {
        let response = try await post(path: "\(teamID)/listCertificates", parameters: [:])
        let certificates = response["certificates"] as? [[String: Any]] ?? []
        return certificates.compactMap { entry in
            guard let serial = entry["serialNumber"] as? String else { return nil }
            return DeveloperCertificate(name: entry["name"] as? String ?? "Certificate",
                                        serialNumber: serial,
                                        certificateID: entry["certificateId"] as? String,
                                        machineName: entry["machineName"] as? String,
                                        expirationDate: entry["expirationDate"] as? Date,
                                        certificateContent: entry["certificateContent"] as? Data)
        }
    }

    /// 提交 CSR，返回新生成的开发证书（含 DER 内容）。
    func submitCSR(teamID: String, csrPEM: String, machineName: String) async throws -> DeveloperCertificate {
        let response = try await post(path: "\(teamID)/submitDevelopmentCSR",
                                      parameters: ["csr": csrPEM, "machineName": machineName])
        let entry = (response["certificate"] as? [String: Any]) ?? response
        guard let serial = entry["serialNumber"] as? String,
              let content = entry["certificateContent"] as? Data else {
            throw AppleAuthError.protocolError("submitDevelopmentCSR 响应缺少证书内容")
        }
        return DeveloperCertificate(name: entry["name"] as? String ?? "LoopSign Certificate",
                                    serialNumber: serial,
                                    certificateID: entry["certificateId"] as? String,
                                    machineName: entry["machineName"] as? String,
                                    expirationDate: entry["expirationDate"] as? Date,
                                    certificateContent: content)
    }

    // MARK: App IDs & profiles

    func listAppIDs(teamID: String) async throws -> [AppIDRecord] {
        let response = try await post(path: "\(teamID)/listAppIds", parameters: [:])
        let appIDs = response["appIds"] as? [[String: Any]] ?? []
        return appIDs.compactMap { entry in
            guard let appIDID = Self.stringValue(entry["appIdId"]), !appIDID.isEmpty else { return nil }
            return AppIDRecord(appIDID: appIDID,
                               identifier: entry["identifier"] as? String ?? entry["name"] as? String ?? "",
                               name: entry["name"] as? String ?? "")
        }
    }

    /// 免费账号没有创建 App ID 的权限，直接下载团队通配描述文件（覆盖所有 Bundle ID）。
    func downloadProfile(teamID: String, appIDID: String) async throws -> ProvisioningProfile {
        let response = try await post(path: "\(teamID)/downloadTeamProvisioningProfile",
                                      parameters: ["appIdId": appIDID])
        guard let data = response["provisioningProfile"] as? Data else {
            throw AppleAuthError.protocolError("downloadTeamProvisioningProfile 响应缺少 provisioningProfile")
        }
        return try ProvisioningProfile.parse(data)
    }

    /// 下载团队下所有设备共享的开发描述文件（不区分 App ID）。
    func downloadTeamProfile(teamID: String) async throws -> ProvisioningProfile {
        let response = try await post(path: "\(teamID)/downloadTeamProvisioningProfile", parameters: [:])
        guard let data = response["provisioningProfile"] as? Data else {
            throw AppleAuthError.protocolError("响应缺少 provisioningProfile")
        }
        return try ProvisioningProfile.parse(data)
    }

    // MARK: Networking

    private func post(path: String, parameters: [String: String]) async throws -> [String: Any] {
        guard let headers = await anisette.current() else {
            throw AppleAuthError.anisetteUnavailable((await anisette.lastError) ?? "本机 anisette 不可用")
        }
        guard let url = URL(string: "\(Endpoint.base)/\(path)") else {
            throw AppleAuthError.network("无效地址 \(path)")
        }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.timeoutInterval = 30
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.setValue("text/xml", forHTTPHeaderField: "Accept")
        headers.apply(to: &request)
        if !session.dsid.isEmpty {
            request.setValue(session.dsid, forHTTPHeaderField: "X-Apple-ID-Session-Id")
        }
        if !session.gsIdmsToken.isEmpty {
            request.setValue(session.gsIdmsToken, forHTTPHeaderField: "X-Apple-GS-Token")
        }

        var allParameters = parameters
        allParameters["clientId"] = clientID
        request.httpBody = Self.formEncoded(allParameters)

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await URLSession.shared.data(for: request)
        } catch {
            throw AppleAuthError.network(error.localizedDescription)
        }
        guard let http = response as? HTTPURLResponse else {
            throw AppleAuthError.network("无 HTTP 响应")
        }
        guard (200..<300).contains(http.statusCode) else {
            let hint = [401, 403].contains(http.statusCode)
                ? "登录态可能已失效，请重新登录后重试。"
                : "请检查网络后重试。"
            throw AppleAuthError.network("开发者服务 HTTP \(http.statusCode)：\(hint)")
        }
        if data.isEmpty { return [:] }
        guard let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            let contentType = http.value(forHTTPHeaderField: "Content-Type") ?? "未知"
            throw AppleAuthError.protocolError("开发者服务响应不是 plist（HTTP \(http.statusCode)，Content-Type: \(contentType)，\(data.count) 字节）。")
        }

        if let resultCode = Self.intValue(plist["resultCode"]), resultCode != 0 {
            let message = (plist["userString"] as? String)
                ?? (plist["resultString"] as? String)
                ?? (plist["errorMessage"] as? String)
                ?? "未知错误"
            throw AppleAuthError.server(code: resultCode, message: message)
        }
        return plist
    }

    // MARK: Helpers

    private static func parseDevice(_ entry: [String: Any]) -> RegisteredDevice? {
        guard let number = entry["deviceNumber"] as? String else { return nil }
        return RegisteredDevice(deviceNumber: number,
                                deviceName: entry["deviceName"] as? String ?? "",
                                deviceID: stringValue(entry["deviceId"]))
    }

    private static func stringValue(_ raw: Any?) -> String? {
        if let string = raw as? String { return string }
        if let number = raw as? NSNumber { return number.stringValue }
        return nil
    }

    private static func intValue(_ raw: Any?) -> Int? {
        if let value = raw as? Int { return value }
        if let number = raw as? NSNumber { return number.intValue }
        if let string = raw as? String { return Int(string) }
        return nil
    }

    private static func formEncoded(_ parameters: [String: String]) -> Data {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
        let pairs = parameters.map { key, value -> String in
            let encodedKey = key.addingPercentEncoding(withAllowedCharacters: allowed) ?? key
            let encodedValue = value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
            return "\(encodedKey)=\(encodedValue)"
        }
        return Data(pairs.joined(separator: "&").utf8)
    }
}
