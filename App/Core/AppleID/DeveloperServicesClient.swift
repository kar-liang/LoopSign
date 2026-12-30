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

/// 开发者服务错误。unauthorized（401/403）表示登录态失效，上层应静默重登后重试一次。
enum DeveloperServicesError: LocalizedError {
    case unauthorized
    case http(Int)

    var errorDescription: String? {
        switch self {
        case .unauthorized: return "登录态已失效，请重新登录后重试。"
        case .http(let status): return "开发者服务 HTTP \(status)，请检查网络后重试。"
        }
    }
}

// MARK: - Client

/// Apple Developer Services 客户端（developerservices2），协议对齐 AltSign：
///
/// - 旧版 action 接口：`POST https://developerservices2.apple.com/services/QH65B2/{action}?clientId=XABBG36SBA`
///   请求体是 XML plist：`{ clientId, protocolVersion, requestId, teamId?, ...参数 }`
/// - 证书列表走 v1 JSON:API：`POST .../services/v1/certificates`（`X-HTTP-Method-Override: GET`），
///   请求体仍是 XML plist（带 `filter[certificateType]=IOS_DEVELOPMENT`），响应是 JSON。
///
/// 认证头：
/// - `X-Apple-I-Identity-Id`: dsid（= GrandSlam 解密 spd 里的 adsid）
/// - `X-Apple-GS-Token`: apptokens 换来的 `com.apple.gs.xcode.auth` 令牌
/// - `X-Apple-App-Info: com.apple.gs.xcode.auth`、`X-Xcode-Version`、`User-Agent: Xcode`
/// - anisette 头族 + `X-MMe-Client-Info`
actor DeveloperServicesClient {

    enum ProtocolConstants {
        static let clientID = "XABBG36SBA"
        static let protocolVersion = "QH65B2"
        static let actionBase = "https://developerservices2.apple.com/services/QH65B2/"
        static let servicesBase = "https://developerservices2.apple.com/services/v1/"
        static let appInfo = "com.apple.gs.xcode.auth"
        static let xcodeVersion = "27.0 (27A5218g)"
    }

    private let session: AppleIDSessionToken
    private let anisette: AnisetteVault

    /// `clientID` 参数保留以兼容调用方；请求里统一使用 Xcode 固定 clientId（XABBG36SBA）。
    init(session: AppleIDSessionToken, anisette: AnisetteVault, clientID: String) {
        self.session = session
        self.anisette = anisette
        _ = clientID
    }

    // MARK: Teams

    func listTeams() async throws -> [DeveloperTeam] {
        let response = try await post(action: "listTeams.action", parameters: [:], teamID: nil)
        let teams = response["teams"] as? [[String: Any]] ?? []
        return teams.compactMap { entry in
            guard let teamID = entry["teamId"] as? String, !teamID.isEmpty else { return nil }
            let memberships = entry["memberships"] as? [[String: Any]] ?? []
            let membershipName = memberships.first?["name"] as? String
            return DeveloperTeam(teamID: teamID,
                                 name: entry["name"] as? String ?? teamID,
                                 status: membershipName ?? entry["status"] as? String,
                                 type: entry["type"] as? String)
        }
    }

    // MARK: Devices

    func listDevices(teamID: String) async throws -> [RegisteredDevice] {
        let response = try await post(action: "ios/listDevices.action", parameters: [:], teamID: teamID)
        let devices = response["devices"] as? [[String: Any]] ?? []
        return devices.compactMap(Self.parseDevice)
    }

    @discardableResult
    func registerDevice(teamID: String, udid: String, name: String) async throws -> [RegisteredDevice] {
        let response = try await post(action: "ios/addDevice.action",
                                      parameters: ["deviceNumber": udid, "name": name],
                                      teamID: teamID)
        let devices = response["devices"] as? [[String: Any]] ?? []
        if !devices.isEmpty { return devices.compactMap(Self.parseDevice) }
        return [RegisteredDevice(deviceNumber: udid, deviceName: name, deviceID: nil)]
    }

    // MARK: Certificates

    func listCertificates(teamID: String) async throws -> [DeveloperCertificate] {
        // AltSign 的 services 请求格式：POST + X-HTTP-Method-Override: GET，
        // body 是 JSON {"urlEncodedQueryParams": "teamId=…&filter[certificateType]=…"}。
        // 之前 plist body 被 Apple 以 HTTP 400 拒绝（0.1.29 真机日志），
        // 旧式 ios/listDevelopmentCertificates.action 不存在（HTTP 404，0.1.30 真机日志）。
        var components = URLComponents()
        components.queryItems = [
            URLQueryItem(name: "teamId", value: teamID),
            URLQueryItem(name: "filter[certificateType]", value: "IOS_DEVELOPMENT"),
        ]
        let query = components.query ?? ""
        guard let url = URL(string: "\(ProtocolConstants.servicesBase)certificates") else {
            throw AppleAuthError.network("无效地址 certificates")
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.timeoutInterval = 30
        request.httpBody = try JSONSerialization.data(withJSONObject: ["urlEncodedQueryParams": query])
        request.setValue("application/vnd.api+json", forHTTPHeaderField: "Content-Type")
        request.setValue("Xcode", forHTTPHeaderField: "User-Agent")
        request.setValue("application/vnd.api+json", forHTTPHeaderField: "Accept")
        request.setValue("GET", forHTTPHeaderField: "X-HTTP-Method-Override")
        try await applyDeveloperHeaders(to: &request)

        let (data, _) = try await send(request)
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let items = json["data"] as? [[String: Any]] else {
            throw AppleAuthError.protocolError("证书列表响应解析失败（\(data.count) 字节）")
        }
        let certificates = items.compactMap { item -> DeveloperCertificate? in
            let attributes = item["attributes"] as? [String: Any] ?? item
            let serial = (attributes["serialNumber"] as? String)
                ?? (attributes["serialNum"] as? String)
                ?? ""
            return DeveloperCertificate(name: attributes["name"] as? String ?? "Certificate",
                                        serialNumber: serial,
                                        certificateID: (item["id"] as? String) ?? (attributes["certificateId"] as? String),
                                        machineName: attributes["machineName"] as? String,
                                        expirationDate: Self.parseDate(attributes["expirationDate"]),
                                        certificateContent: Self.certificateContent(from: attributes) ?? Self.certificateContent(from: item))
        }
        AppLog.info("devservices", "证书列表：\(certificates.count) 张，其中 \(certificates.filter { $0.certificateContent != nil }.count) 张带内容")
        return certificates
    }

    /// 提交 CSR，返回新生成的开发证书（含 DER 内容）。
    /// machineId 必须稳定（同一 ID+团队固定）：随机 machineId 会让每次提交都被
    /// Apple 当作新机器，证书名额更快耗尽（2026-12-18 0.1.27 首装前审计）。
    /// 响应缺证书内容时回退到证书列表按序列号/machineName 找回。
    func submitCSR(teamID: String, csrPEM: String, machineId: String, machineName: String) async throws -> DeveloperCertificate {
        let response = try await post(action: "ios/submitDevelopmentCSR.action",
                                      parameters: ["csrContent": csrPEM,
                                                   "machineId": machineId,
                                                   "machineName": machineName],
                                      teamID: teamID)
        let entry = (response["certRequest"] as? [String: Any]) ?? response
        let attributes = entry["attributes"] as? [String: Any] ?? entry
        guard let content = Self.certificateContent(from: attributes) ?? Self.certificateContent(from: entry) else {
            let serial = (attributes["serialNumber"] as? String) ?? (attributes["serialNum"] as? String) ?? ""
            AppLog.warn("devservices", "submitDevelopmentCSR 响应缺少证书内容，回退证书列表查找（serial \(serial)）")
            let certificates = try await listCertificates(teamID: teamID)
            let match = certificates.first { !serial.isEmpty && $0.serialNumber == serial }
                ?? certificates.first { $0.machineName == machineName && $0.certificateContent != nil }
            guard let match, match.certificateContent != nil else {
                throw AppleAuthError.protocolError("submitDevelopmentCSR 响应缺少证书内容，证书列表中也未找到")
            }
            return match
        }
        let serial = (attributes["serialNumber"] as? String) ?? (attributes["serialNum"] as? String) ?? ""
        return DeveloperCertificate(name: attributes["name"] as? String ?? "LoopSign Certificate",
                                    serialNumber: serial,
                                    certificateID: (entry["id"] as? String) ?? (attributes["certificateId"] as? String),
                                    machineName: attributes["machineName"] as? String,
                                    expirationDate: Self.parseDate(attributes["expirationDate"]),
                                    certificateContent: content)
    }

    // MARK: App IDs & profiles

    func listAppIDs(teamID: String) async throws -> [AppIDRecord] {
        let response = try await post(action: "ios/listAppIds.action", parameters: [:], teamID: teamID)
        let appIDs = response["appIds"] as? [[String: Any]] ?? []
        return appIDs.compactMap { entry in
            guard let appIDID = Self.stringValue(entry["appIdId"]), !appIDID.isEmpty else { return nil }
            return AppIDRecord(appIDID: appIDID,
                               identifier: entry["identifier"] as? String ?? "",
                               name: entry["name"] as? String ?? "")
        }
    }

    /// 创建 App ID（免费个人团队可用，每周 10 个新名额；AltStore 同样走此接口）。
    /// identifier 为完整 Bundle ID；name 仅保留字母数字与空格（Apple 对名称有字符限制）。
    func createAppID(teamID: String, identifier: String, name: String) async throws -> AppIDRecord {
        let sanitized = String(name.unicodeScalars.filter {
            CharacterSet.alphanumerics.contains($0) || $0 == " "
        }).trimmingCharacters(in: .whitespaces)
        let response = try await post(action: "ios/addAppId.action",
                                      parameters: ["identifier": identifier,
                                                   "name": sanitized.isEmpty ? "LoopSign App" : sanitized],
                                      teamID: teamID)
        let entry = (response["appId"] as? [String: Any]) ?? response
        guard let appIDID = Self.stringValue(entry["appIdId"]), !appIDID.isEmpty else {
            throw AppleAuthError.protocolError("addAppId 响应缺少 appIdId（键：\(entry.keys.sorted().joined(separator: ","))）")
        }
        return AppIDRecord(appIDID: appIDID,
                           identifier: entry["identifier"] as? String ?? identifier,
                           name: entry["name"] as? String ?? sanitized)
    }

    /// 下载指定 App ID 的团队描述文件（通配 App ID 覆盖所有 Bundle ID）。
    func downloadProfile(teamID: String, appIDID: String) async throws -> ProvisioningProfile {
        let response = try await post(action: "ios/downloadTeamProvisioningProfile.action",
                                      parameters: ["appIdId": appIDID],
                                      teamID: teamID)
        guard let entry = response["provisioningProfile"] as? [String: Any],
              let data = entry["encodedProfile"] as? Data else {
            throw AppleAuthError.protocolError("downloadTeamProvisioningProfile 响应缺少 encodedProfile")
        }
        return try ProvisioningProfile.parse(data)
    }

    func downloadTeamProfile(teamID: String) async throws -> ProvisioningProfile {
        let response = try await post(action: "ios/downloadTeamProvisioningProfile.action", parameters: [:], teamID: teamID)
        guard let entry = response["provisioningProfile"] as? [String: Any],
              let data = entry["encodedProfile"] as? Data else {
            throw AppleAuthError.protocolError("响应缺少 encodedProfile")
        }
        return try ProvisioningProfile.parse(data)
    }

    // MARK: - 旧版 action 请求

    private func post(action: String, parameters: [String: String], teamID: String?) async throws -> [String: Any] {
        guard let url = URL(string: "\(ProtocolConstants.actionBase)\(action)?clientId=\(ProtocolConstants.clientID)") else {
            throw AppleAuthError.network("无效地址 \(action)")
        }
        let body = try await makeBody(parameters: parameters, teamID: teamID)

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.timeoutInterval = 30
        request.httpBody = try PropertyListSerialization.data(fromPropertyList: body, format: .xml, options: 0)
        request.setValue("text/x-xml-plist", forHTTPHeaderField: "Content-Type")
        request.setValue("Xcode", forHTTPHeaderField: "User-Agent")
        request.setValue("text/x-xml-plist", forHTTPHeaderField: "Accept")
        try await applyDeveloperHeaders(to: &request)

        let (data, response) = try await send(request)
        if data.isEmpty { return [:] }
        guard let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            let contentType = (response as? HTTPURLResponse)?.value(forHTTPHeaderField: "Content-Type") ?? "未知"
            throw AppleAuthError.protocolError("开发者服务响应不是 plist（Content-Type: \(contentType)，\(data.count) 字节）。")
        }
        if let resultCode = Self.intValue(plist["resultCode"]), resultCode != 0 {
            let message = (plist["userString"] as? String)
                ?? (plist["resultString"] as? String)
                ?? (plist["errorMessage"] as? String)
                ?? "未知错误"
            // 会话过期常以 HTTP 200 + resultCode 1100 返回（2026-12-20 实测），
            // 必须映射为 unauthorized，上层才会静默重登后重试。
            if Self.isSessionExpired(code: resultCode, message: message) {
                AppLog.warn("devservices", "会话已过期（\(resultCode)），按登录态失效处理")
                throw DeveloperServicesError.unauthorized
            }
            throw AppleAuthError.server(code: resultCode, message: message)
        }
        return plist
    }

    static func isSessionExpired(code: Int, message: String) -> Bool {
        code == 1100 || message.lowercased().contains("session has expired")
    }

    // MARK: - v1 JSON:API 请求（证书列表）


    // MARK: - 公共构造

    private func makeBody(parameters: [String: String], teamID: String?) async throws -> [String: Any] {
        var body: [String: Any] = [
            "clientId": ProtocolConstants.clientID,
            "protocolVersion": ProtocolConstants.protocolVersion,
            "requestId": UUID().uuidString.uppercased()
        ]
        if let teamID, !teamID.isEmpty { body["teamId"] = teamID }
        for (key, value) in parameters { body[key] = value }
        return body
    }

    /// 开发者服务认证头：Xcode 身份 + GrandSlam 会话令牌 + anisette 头族。
    private func applyDeveloperHeaders(to request: inout URLRequest) async throws {
        guard let headers = await anisette.current() else {
            throw AppleAuthError.anisetteUnavailable((await anisette.lastError) ?? "本机 anisette 不可用")
        }

        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        formatter.timeZone = TimeZone(secondsFromGMT: 0)

        var values: [String: String] = [
            "Accept-Language": "en-us",
            "X-Apple-App-Info": ProtocolConstants.appInfo,
            "X-Xcode-Version": ProtocolConstants.xcodeVersion,
            "X-Apple-I-Identity-Id": session.dsid,
            "X-Apple-GS-Token": session.authToken,
            "X-Apple-I-MD": headers.oneTimePassword,
            "X-Apple-I-MD-M": headers.machineID,
            "X-Apple-I-MD-RINFO": headers.routingInfo,
            "X-Mme-Device-Id": headers.deviceUniqueIdentifier,
            "X-Apple-I-Client-Time": formatter.string(from: Date()),
            "X-Apple-Locale": "en_US",
            "X-Apple-I-Locale": "en_US",
            "X-Apple-I-TimeZone": TimeZone.current.abbreviation() ?? "GMT"
        ]
        if !headers.localUserID.isEmpty { values["X-Apple-I-MD-LU"] = headers.localUserID }
        if let clientInfo = headers.clientInfo, !clientInfo.isEmpty {
            // 分阶段宣称：开发者服务与 apptokens 一致宣称 Mac（非 Mac 身份不发 Xcode 令牌，
            // 后续服务也要 Mac 宣称）；anisette 头与 identifier 不变，原始 Mac 身份行为不变。
            let stageInfo = AnisetteClientInfo(clientInfo: clientInfo,
                                               userAgent: headers.userAgent ?? "").forXcodeTokenStage
            values["X-MMe-Client-Info"] = stageInfo.normalizedForApple
            values["User-Agent"] = stageInfo.userAgent
        }
        for (key, value) in values where !value.isEmpty {
            request.setValue(value, forHTTPHeaderField: key)
        }
    }

    private func send(_ request: URLRequest) async throws -> (Data, URLResponse) {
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
            if [401, 403].contains(http.statusCode) {
                AppLog.warn("devservices", "HTTP \(http.statusCode)，登录态失效")
                throw DeveloperServicesError.unauthorized
            }
            let bodyText = String(data: data, encoding: .utf8) ?? ""
            AppLog.error("devservices", "HTTP \(http.statusCode)：\(String(bodyText.prefix(400)))")
            throw DeveloperServicesError.http(http.statusCode)
        }
        return (data, response)
    }

    // MARK: - Helpers

    private static func parseDevice(_ entry: [String: Any]) -> RegisteredDevice? {
        guard let number = entry["deviceNumber"] as? String else { return nil }
        return RegisteredDevice(deviceNumber: number,
                                deviceName: entry["name"] as? String ?? "",
                                deviceID: entry["deviceClass"] as? String)
    }

    private static func certificateContent(from attributes: [String: Any]) -> Data? {
        if let data = attributes["certContent"] as? Data { return data }
        if let encoded = attributes["certificateContent"] as? String {
            return Data(base64Encoded: encoded, options: .ignoreUnknownCharacters)
        }
        if let data = attributes["certificateContent"] as? Data { return data }
        return nil
    }

    private static func parseDate(_ raw: Any?) -> Date? {
        if let date = raw as? Date { return date }
        if let number = raw as? NSNumber { return Date(timeIntervalSince1970: number.doubleValue / 1000) }
        if let string = raw as? String {
            let iso = ISO8601DateFormatter()
            if let date = iso.date(from: string) { return date }
            iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            return iso.date(from: string)
        }
        return nil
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
}
