import Foundation
import Network

/// 一次性网络类型探测：当前是否只有蜂窝可用（供「允许蜂窝网络续签」开关）。
enum NetworkReachability {
    static func isCellularOnly() async -> Bool {
        await withCheckedContinuation { continuation in
            let monitor = NWPathMonitor()
            let gate = ResumeGate()
            monitor.pathUpdateHandler = { path in
                guard gate.claim() else { return }
                monitor.cancel()
                let cellular = path.status == .satisfied
                    && path.usesInterfaceType(.cellular)
                    && !path.usesInterfaceType(.wifi)
                    && !path.usesInterfaceType(.wiredEthernet)
                continuation.resume(returning: cellular)
            }
            monitor.start(queue: DispatchQueue(label: "com.loopsign.reachability"))
            DispatchQueue.global().asyncAfter(deadline: .now() + 2) {
                guard gate.claim() else { return }
                monitor.cancel()
                continuation.resume(returning: false)
            }
        }
    }
}

