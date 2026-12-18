import AVFoundation
import Foundation
import UIKit
import UserNotifications

/// 本机配对期间的后台保活：用户切到「设置」操作时 LoopSign 必须继续应答配对连接，
/// 单靠后台任务几秒就结束。做法：静音循环播放（混音、不抢占用户音乐）+ 后台任务，
/// 只在配对进行期间运行。配对码生成时若 App 不在前台，用限时通知把码送到用户眼前。
@MainActor
final class PairingKeepAlive {
    private var player: AVAudioPlayer?
    private var background = UIBackgroundTaskIdentifier.invalid
    private var running = false

    func start() {
        guard !running else { return }
        running = true
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        beginBackgroundTask()
        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(.playback, options: [.mixWithOthers])
            try session.setActive(true)
            let player = try AVAudioPlayer(data: Self.silenceWAV)
            player.numberOfLoops = -1
            player.volume = 0
            let started = player.play()
            self.player = player
            AppLog.info("install", "配对保活音频已启动（play=\(started)，playing=\(player.isPlaying)）")
            DispatchQueue.main.asyncAfter(deadline: .now() + 2) { [weak self] in
                guard let self, self.running else { return }
                AppLog.info("install", "配对保活音频 2 秒后状态：playing=\(self.player?.isPlaying ?? false)")
            }
        } catch {
            AppLog.warn("install", "配对保活启动失败：\(error.localizedDescription)")
        }
    }

    func stop() {
        guard running else { return }
        running = false
        player?.stop()
        player = nil
        let session = AVAudioSession.sharedInstance()
        try? session.setCategory(.ambient)
        try? session.setActive(false, options: [.notifyOthersOnDeactivation])
        endBackgroundTask()
        UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: ["loopsign-pairing-pin"])
    }

    /// 配对码生成时调用：App 在后台则发限时通知，用户在设置里就能看到码。
    func notifyPin(_ pin: String) {
        guard UIApplication.shared.applicationState != .active else { return }
        let display = pin.count == 6 ? "\(pin.prefix(3)) \(pin.suffix(3))" : pin
        let center = UNUserNotificationCenter.current()
        center.requestAuthorization(options: [.alert, .sound]) { granted, _ in
            guard granted else { return }
            let content = UNMutableNotificationContent()
            content.title = "LoopSign 配对码：\(display)"
            content.body = "在「设置 › 隐私与安全性 › 开发者模式」里输入这个配对码。"
            content.interruptionLevel = .timeSensitive
            center.add(UNNotificationRequest(identifier: "loopsign-pairing-pin", content: content, trigger: nil)) { error in
                if let error {
                    AppLog.warn("install", "配对码通知调度失败：\(error.localizedDescription)")
                } else {
                    AppLog.info("install", "配对码通知已调度")
                }
            }
        }
    }

    private func beginBackgroundTask() {
        endBackgroundTask()
        background = UIApplication.shared.beginBackgroundTask(withName: "LoopSign pairing") { [weak self] in
            Task { @MainActor in self?.endBackgroundTask() }
        }
    }

    private func endBackgroundTask() {
        if background != .invalid {
            UIApplication.shared.endBackgroundTask(background)
            background = .invalid
        }
    }

    /// 1 秒 8kHz 16-bit 单声道静音 WAV。
    private static let silenceWAV: Data = {
        let rate: UInt32 = 8000
        let samples: UInt32 = 8000
        let bytes = samples * 2
        var data = Data()
        func append<T: FixedWidthInteger>(_ value: T) {
            withUnsafeBytes(of: value.littleEndian) { data.append(contentsOf: $0) }
        }
        data.append(contentsOf: Array("RIFF".utf8)); append(UInt32(36 + bytes))
        data.append(contentsOf: Array("WAVEfmt ".utf8)); append(UInt32(16)); append(UInt16(1)); append(UInt16(1))
        append(rate); append(rate * 2); append(UInt16(2)); append(UInt16(16))
        data.append(contentsOf: Array("data".utf8)); append(bytes)
        data.append(Data(count: Int(bytes)))
        return data
    }()
}
