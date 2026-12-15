import Foundation

/// 主 App 与回环隧道扩展共用的常量。
/// 改 Bundle ID / App Group 时只需要改这里 + project.yml + 两个 entitlements。
public enum LoopbackConstants {
    public static let appGroupID = "group.com.loopsign.app"
    public static let tunnelBundleID = "com.loopsign.app.loopback"

    /// 回环虚拟网关：App 连接 10.7.0.1:<port>，扩展把连接中继到设备本机 127.0.0.1:<port>。
    /// 源地址因此变成 10.7.0.1（utun 地址），系统守护进程（remoted / lockdownd）会把它当成远端连接接受。
    public static let gateway = "10.7.0.1"
    public static let subnet = "10.7.0.0"
    public static let netmask = "255.255.255.0"
    public static let mtu = 1500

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

    /// 本机 AuthKit 拿不到 anisette 时的默认远程服务（anisette-v3-server 兼容，GET / 返回 X-Apple-I-MD* 头）。
    public static let defaultAnisetteServer = "https://ani.sidestore.io"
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
