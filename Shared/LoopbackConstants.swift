import Foundation

/// 应用常量。改 Bundle ID / App Group 时只需要改这里 + project.yml + entitlements。
public enum LoopbackConstants {
    public static let appGroupID = "group.com.loopsign.app"

    /// 回环对端地址：App 连接 10.7.0.1:<port> 即可到达设备本机服务
    /// （remoted / lockdownd 会按远端连接接受）。内置回环扩展与外部
    /// LocalDevVPN / StosVPN 都用这个约定地址，两者可互为备选。
    public static let gateway = "10.7.0.1"
    /// 内置回环隧道的本机接口地址（utun 地址，/32）。
    public static let interfaceAddress = "10.7.1.1"
    public static let subnet = "10.7.0.0"
    public static let netmask = "255.255.255.0"
    public static let mtu = 1500

    /// 内置回环扩展的 Bundle ID（回退值；运行时优先从嵌入的 appex 动态读取，
    /// 抗重签名工具改写 Bundle ID）。
    public static let tunnelBundleID = "com.loopsign.app.loopback"
    /// 嵌入扩展的 appex 目录名。
    public static let tunnelExtensionName = "LoopbackTunnel"

    /// iOS 17+ 远程配对服务（RSD）监听端口。
    public static let rsdPort: UInt16 = 49152
    /// 兼容 usbmuxd 语义的本地端口（保留）。
    public static let usbmuxPort: UInt16 = 27015

    public static let renewalTaskID = "com.loopsign.app.renewal"
    public static let refreshTaskID = "com.loopsign.app.refresh"

    public static let pairingFileName = "pairing.plist"
    public static let recordsFileName = "signed-apps.json"
    public static let settingsFileName = "settings.json"
    public static let anisetteVaultFileName = "anisette-vault.json"

    /// anisette v3 远程配给服务（本机生成独立 identifier 配给），默认顺序：
    /// ani3 第一、mac-ani 第二、new.ani 第三。用户在设置里填了服务器时只用那一台，
    /// 留空才按此顺序回退。旧 v1 共享身份服务（ani.sidestore.io 的 GET /）
    /// 已被 Apple 拒绝，不再使用。
    public static let defaultAnisetteServer = "https://ani3.stikstore.app"
    /// v3 回退服务器（jkcoxson 的 Mac ADI 节点）。
    public static let fallbackAnisetteServer = "https://mac-ani.jkcoxson.com"
    /// v3 第二回退服务器（SideStore 的 Windows ADI 节点）。
    public static let extraAnisetteServer = "https://new.ani.sidestore.io"
    /// 留空配置时的默认服务器顺序。
    public static let defaultAnisetteServers = [defaultAnisetteServer, fallbackAnisetteServer, extraAnisetteServer]
}

public enum SharedContainer {
    public static var defaults: UserDefaults {
        UserDefaults(suiteName: LoopbackConstants.appGroupID) ?? .standard
    }

    public static var rootURL: URL {
        if let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: LoopbackConstants.appGroupID) {
            return url
        }
        // 没有 App Group 权限（例如免费 Apple ID 自签调试）时退回 Documents，保证代码不崩。
        let url = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        return url
    }

    public static func fileURL(_ name: String) -> URL {
        rootURL.appendingPathComponent(name, isDirectory: false)
    }
}

/// 扩展通过 handleAppMessage 返回给 App 的运行统计。
public struct LoopbackStats: Codable, Sendable {
    public var activeConnections: Int
    public var totalConnections: Int
    public var bytesToDevice: UInt64
    public var bytesFromDevice: UInt64
    public var droppedPackets: UInt64
    public var startedAt: Date?

    public init(activeConnections: Int = 0,
                totalConnections: Int = 0,
                bytesToDevice: UInt64 = 0,
                bytesFromDevice: UInt64 = 0,
                droppedPackets: UInt64 = 0,
                startedAt: Date? = nil) {
        self.activeConnections = activeConnections
        self.totalConnections = totalConnections
        self.bytesToDevice = bytesToDevice
        self.bytesFromDevice = bytesFromDevice
        self.droppedPackets = droppedPackets
        self.startedAt = startedAt
    }
}

