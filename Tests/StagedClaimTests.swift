import XCTest
@testable import LoopSign

/// 分阶段宣称：init/complete/双重认证保持 anisette 原始身份，
/// apptokens 与开发者服务在非 Mac 身份时改宣称 Mac（ec=-80046 对策）。
final class StagedClaimTests: XCTestCase {
    private let windowsInfo = AnisetteClientInfo(
        clientInfo: "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.iTunes/12.12.4.1)>",
        userAgent: "akd/1.0 CFNetwork/808.1.4")
    private let macInfo = AnisetteClientInfo(
        clientInfo: "<Mac15,7> <macOS;27.0;26A5378j> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
        userAgent: "akd/1.0 CFNetwork/808.1.4")

    /// windows 身份在 apptokens 阶段宣称 Mac（client_info 与 User-Agent 成对切换）。
    func testWindowsClaimsMacAtTokenStage() {
        let stage = windowsInfo.forXcodeTokenStage
        XCTAssertEqual(stage.kind, "macos")
        XCTAssertEqual(stage.clientInfo, AnisetteClientInfo.macClaimClientInfo)
        XCTAssertEqual(stage.userAgent, AnisetteClientInfo.macClaimUserAgent)
        XCTAssertTrue(stage.normalizedForApple.contains("<Mac OS X;"))
    }

    /// android 身份同样改宣称 Mac。
    func testAndroidClaimsMacAtTokenStage() {
        let android = AnisetteClientInfo(
            clientInfo: "<Pixel> <Android;14> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
            userAgent: "akd/1.0")
        XCTAssertEqual(android.forXcodeTokenStage.clientInfo,
                       AnisetteClientInfo.macClaimClientInfo)
    }

    /// 原始身份已是 Mac 时行为不变（原样返回，不替换机型/版本）。
    func testMacIdentityUnchangedAtTokenStage() {
        XCTAssertEqual(macInfo.forXcodeTokenStage, macInfo)
    }

    /// init/complete 阶段用原始身份：forXcodeTokenStage 不修改原值本身。
    func testOriginalIdentityUnchangedForInitStage() {
        _ = windowsInfo.forXcodeTokenStage
        XCTAssertEqual(windowsInfo.kind, "windows")
        XCTAssertTrue(windowsInfo.clientInfo.contains("<Windows;"))
    }
}
