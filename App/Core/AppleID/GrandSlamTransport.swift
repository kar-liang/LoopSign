import Foundation

/// anisette 服务器给出的客户端描述（与 ADI 类型一致，GSA 请求头必须与它匹配）。
struct AnisetteClientInfo: Codable, Equatable, Sendable {
    var clientInfo: String
    var userAgent: String

    enum CodingKeys: String, CodingKey {
        case clientInfo = "client_info"
        case userAgent = "user_agent"
    }

    /// 客户端类型粗分：windows / android / macos / other（仅用于日志与诊断）。
    var kind: String {
        let lower = clientInfo.lowercased()
        if lower.contains("windows") { return "windows" }
        if lower.contains("android") { return "android" }
        if lower.contains("macos") || lower.contains("mac os") { return "macos" }
        return "other"
    }

    /// v3 是本机独立配给（每安装一个 adi_pb），与被 Apple 拒绝的 v1 共享 macOS 身份不同；
    /// 主流 v3 服务器（jkcoxson / SideStore）client_info 本身就是 macOS ADI 且在役可用，
    /// 因此不再按类型拒绝，类型只进日志。若 GSA 真拒绝，登录熔断会兜底暂停。
    var isUsableForRemoteLogin: Bool { !clientInfo.isEmpty }

    /// 发给 Apple 的 client-info 拼写归一：GSA 登录服务器对 `<macOS;…>` 拼写直接回 HTTP 503，
    /// 只认 `<Mac OS X;…>`（AltServer 1.8.5 起即如此处理）。mac-ani.jkcoxson.com 的
    /// client_info 是 `<Mac15,7> <macOS;27.0;…>`，原样转发会让登录恒 503（2026-12-20 真机日志）。
    /// 只改 OS 拼写 token，机型/版本/构建号原样保留，与 ADI 身份仍一致。
    var normalizedForApple: String { Self.normalizedForApple(clientInfo) }

    static func normalizedForApple(_ raw: String) -> String {
        raw.replacingOccurrences(of: "<macOS;", with: "<Mac OS X;")
    }

    /// apptokens / 开发者服务阶段宣称的 Mac 身份（与 URL bag 谎报的 client-info 同一份）。
    static let macClaimClientInfo = "<Mac15,7> <Mac OS X;27.0;26A5378j> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
    static let macClaimUserAgent = "akd/1.0 CFNetwork/808.1.4"

    /// 分阶段宣称：init / complete / 双重认证保持 anisette 原始身份（windows/android 均可过 GSA），
    /// 但 apptokens 阶段 Apple 做 Xcode 令牌策略检查，非 Mac 身份不发 com.apple.gs.xcode.auth
    /// 令牌（ec=-80046），后续开发者服务同样要宣称 Mac。原始身份已是 Mac 时原样返回；
    /// anisette 头与 identifier 不在此处，始终不变。
    var forXcodeTokenStage: AnisetteClientInfo {
        guard kind != "macos" else { return self }
        return AnisetteClientInfo(clientInfo: Self.macClaimClientInfo,
                                  userAgent: Self.macClaimUserAgent)
    }
}

/// apptokens 同会话宣称变体探针：改宣称 Mac 后 ec=-80046 消失但报 ec=-22410，
/// 嫌疑是平台与 ADI 一致性检查。同一次登录内依次试不同 Mac 宣称形态，
/// 只改 X-MMe-Client-Info / User-Agent 成对宣称，anisette 头、identifier、CPD 不变；
/// 成功即停，全部失败返回最后一个错误。原始身份已是 Mac 时不探针，行为不变。
struct AppTokenClaimVariant: Equatable, Sendable {
    var name: String
    var info: AnisetteClientInfo
    /// true 时 client-info 原样发送，不做 `<macOS;` → `<Mac OS X;` 归一
    /// （探针要判别的正是拼写本身，归一会把变体抹掉）。
    var preserveSpelling: Bool
}

extension AnisetteClientInfo {
    /// 非 Mac 原始身份的探针变体序列（顺序即尝试顺序）。
    static let appTokenProbeVariants: [AppTokenClaimVariant] = [
        AppTokenClaimVariant(
            name: "mac15-mac-os-x",
            info: AnisetteClientInfo(clientInfo: macClaimClientInfo,
                                     userAgent: macClaimUserAgent),
            preserveSpelling: false),
        AppTokenClaimVariant(
            name: "mac15-macos-spelling",
            info: AnisetteClientInfo(
                clientInfo: "<Mac15,7> <macOS;27.0;26A5378j> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
                userAgent: macClaimUserAgent),
            preserveSpelling: true),
        AppTokenClaimVariant(
            name: "macbookpro13-legacy",
            info: AnisetteClientInfo(
                clientInfo: "<MacBookPro13,3> <Mac OS X;26.6;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
                userAgent: "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0"),
            preserveSpelling: false),
        AppTokenClaimVariant(
            name: "macbookpro16-server-macos",
            info: AnisetteClientInfo(
                clientInfo: "<MacBookPro16,2> <Mac OS X;26.7.1;25G241> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
                userAgent: macClaimUserAgent),
            preserveSpelling: false)
    ]

    /// 本次 apptokens 应尝试的变体（0.4.1 收敛）：原始 Mac 身份只试原始宣称一次
    /// （original-mac）；非 Mac 身份只留分阶段宣称现行变体一个，不再多变体探针
    /// （探针已坐实一致性检查，正式路线是 Mac ADI 后端）。
    var appTokenVariants: [AppTokenClaimVariant] {
        guard kind != "macos" else {
            return [AppTokenClaimVariant(name: "original-mac", info: self, preserveSpelling: false)]
        }
        return [Self.appTokenProbeVariants[0]]
    }
}

enum AppTokenProbe {
    /// 依次尝试变体，成功即停；全部失败抛最后一个错误。
    /// attempt 抛错即视为该变体失败（调用方负责区分可继续/不可继续的错误并记录 ec）。
    static func run<T>(variants: [AppTokenClaimVariant],
                       attempt: (AppTokenClaimVariant) async throws -> T) async throws -> T {
        var lastError: Error?
        for variant in variants {
            do {
                return try await attempt(variant)
            } catch {
                lastError = error
            }
        }
        throw lastError ?? AppleAuthError.protocolError("apptokens 无可用宣称变体。")
    }
}

/// GrandSlam 传输层：URL bag 拉取与 plist 请求封装（对齐 isideload 的 GrandSlam 客户端）。
///
/// - URL bag：`GET /grandslam/GsService2/lookup`，拿到 gsService / midStartProvisioning 等地址；
///   拉 bag 时按 isideload 的做法谎报 macOS client-info（否则拿到错误的 bag）。
/// - plist 请求：基础头（X-Mme-Client-Info / User-Agent / X-Xcode-Version / X-Apple-App-Info）
///   必须与 anisette 的 ADI 类型一致；响应统一解开 `Response` 字典。
enum GrandSlamTransport {
    static let xcodeVersion = "27.0 (27A5218g)"
    static let appInfo = "com.apple.gs.xcode.auth"
    /// 来源 App 身份声明：2026-12-25 起 GrandSlam 要求第一次认证请求（SRP init）
    /// 就声明来源 App，缺了在校验密码前回 ec=-20970。社区真机验证
    /// （SideInstaller 2.7.1 / SideSign PR #13、#15 / iloader #1648）：
    /// X-Apple-Client-App-Name + X-Apple-I-Client-Bundle-Id 两头（自有名称即可）
    /// 加 cpd 的 capp/cbid，init 与 complete 都带。
    static let clientAppName = "LoopSign"
    static let clientBundleID = "com.loopsign.app"
    static let fallbackGsServiceURL = "https://gsa.apple.com/grandslam/GsService2"
    private static let urlBagURL = "https://gsa.apple.com/grandslam/GsService2/lookup"
    private static let urlBagClientInfo = AnisetteClientInfo.macClaimClientInfo

    private static let bagCache = URLBagCache()

    /// 拉取（或复用缓存的）URL bag。失败时返回空表，调用方回退到写死地址。
    static func urlBag(clientInfo: AnisetteClientInfo) async -> [String: String] {
        if let cached = await bagCache.value() { return cached }
        do {
            let urls = try await fetchURLBag(clientInfo: clientInfo)
            await bagCache.store(urls)
            return urls
        } catch {
            AppLog.warn("gsa", "URL bag 拉取失败，使用回退地址：\(error.localizedDescription)")
            return [:]
        }
    }

    static func gsServiceURL(clientInfo: AnisetteClientInfo) async -> String {
        let bag = await urlBag(clientInfo: clientInfo)
        return bag["gsService"] ?? fallbackGsServiceURL
    }

    /// 从 URL bag 取某个接口地址（如 trustedDeviceSecondaryAuth / validateCode），取不到用回退地址。
    static func bagURL(_ key: String, clientInfo: AnisetteClientInfo, fallback: String) async -> String {
        let bag = await urlBag(clientInfo: clientInfo)
        return bag[key] ?? fallback
    }

    private static func fetchURLBag(clientInfo: AnisetteClientInfo) async throws -> [String: String] {
        guard let url = URL(string: urlBagURL) else { throw AppleAuthError.network("无效的 URL bag 地址") }
        var request = URLRequest(url: url)
        request.timeoutInterval = 30
        applyBaseHeaders(to: &request, clientInfo: clientInfo)
        request.setValue(urlBagClientInfo, forHTTPHeaderField: "X-Mme-Client-Info")

        let (data, response) = try await send(request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw AppleAuthError.network("URL bag HTTP \((response as? HTTPURLResponse)?.statusCode ?? 0)")
        }
        guard let decoded = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              let urls = decoded["urls"] as? [String: Any] else {
            throw AppleAuthError.protocolError("URL bag 响应缺少 urls 字典")
        }
        var result: [String: String] = [:]
        for (key, value) in urls {
            if let string = value as? String { result[key] = string }
        }
        return result
    }

    /// 发送 GrandSlam plist 请求并返回解开 `Response` 后的字典（无 Response 时返回整表）。
    /// - wrap: true 时请求体按 `{Header: {Version: 1.0.1}, Request: body}` 封装（GsService2 与配给接口）；
    ///   false 时直接发送 body（/auth/verify 等旧接口）。
    static func plistPost(url: String,
                          body: [String: Any],
                          wrap: Bool,
                          emptyHeader: Bool = false,
                          clientInfo: AnisetteClientInfo,
                          normalizeClientInfo: Bool = true,
                          includeAppIdentity: Bool = false,
                          extraHeaders: [String: String] = [:]) async throws -> [String: Any] {
        guard let endpoint = URL(string: url) else {
            throw AppleAuthError.network("无效地址 \(url)")
        }
        var request = URLRequest(url: endpoint)
        request.httpMethod = "POST"
        request.timeoutInterval = 30
        applyBaseHeaders(to: &request, clientInfo: clientInfo, normalizeClientInfo: normalizeClientInfo, includeAppIdentity: includeAppIdentity)
        for (key, value) in extraHeaders where !value.isEmpty {
            request.setValue(value, forHTTPHeaderField: key)
        }
        // 配给的 midStart/midFinish 按 isideload 参考实现用空 Header；GSA 登录请求用 Version 1.0.1。
        let header: [String: Any] = emptyHeader ? [:] : ["Version": "1.0.1"]
        let requestBody: [String: Any] = wrap ? ["Header": header, "Request": body] : body
        request.httpBody = try PropertyListSerialization.data(fromPropertyList: requestBody, format: .xml, options: 0)

        let (data, response) = try await send(request)
        guard let http = response as? HTTPURLResponse else {
            throw AppleAuthError.network("无 HTTP 响应")
        }
        guard (200..<500).contains(http.statusCode) else {
            throw AppleAuthError.network("HTTP \(http.statusCode)")
        }
        if http.statusCode == 429 || http.statusCode == 503 {
            throw AppleAuthError.network("HTTP \(http.statusCode)（Apple 服务繁忙）")
        }
        guard let decoded = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            let contentType = http.value(forHTTPHeaderField: "Content-Type") ?? "未提供"
            throw AppleAuthError.protocolError("GrandSlam 响应不是 plist（HTTP \(http.statusCode)，Content-Type: \(contentType)，\(data.count) 字节）。未记录响应正文。")
        }
        if let responseBody = decoded["Response"] as? [String: Any] {
            return responseBody
        }
        return decoded
    }

    static func applyBaseHeaders(to request: inout URLRequest,
                                 clientInfo: AnisetteClientInfo,
                                 normalizeClientInfo: Bool = true,
                                 includeAppIdentity: Bool = false) {
        request.setValue("text/x-xml-plist", forHTTPHeaderField: "Content-Type")
        request.setValue("text/x-xml-plist", forHTTPHeaderField: "Accept")
        // 探针变体 preserveSpelling 时原样发送（判别拼写本身）；其余走归一。
        request.setValue(normalizeClientInfo ? clientInfo.normalizedForApple : clientInfo.clientInfo,
                         forHTTPHeaderField: "X-Mme-Client-Info")
        request.setValue(clientInfo.userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue(xcodeVersion, forHTTPHeaderField: "X-Xcode-Version")
        request.setValue(appInfo, forHTTPHeaderField: "X-Apple-App-Info")
        // 身份头只在 init/complete 带（SideInstaller 实测 apptokens/2FA 无名也应答，
        // 且自有名字带进 apptokens 是否影响 Xcode token 未验证，不冒这个险）。
        if includeAppIdentity {
            request.setValue(clientAppName, forHTTPHeaderField: "X-Apple-Client-App-Name")
            request.setValue(clientBundleID, forHTTPHeaderField: "X-Apple-I-Client-Bundle-Id")
        }
        request.setValue("close", forHTTPHeaderField: "Connection")
    }

    private static func send(_ request: URLRequest) async throws -> (Data, URLResponse) {
        do {
            return try await URLSession.shared.data(for: request)
        } catch {
            throw AppleAuthError.network(error.localizedDescription)
        }
    }
}

private actor URLBagCache {
    private var cached: [String: String]?

    func value() -> [String: String]? { cached }

    func store(_ urls: [String: String]) { cached = urls }
}
