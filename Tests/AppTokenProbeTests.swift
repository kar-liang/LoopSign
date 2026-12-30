import XCTest
@testable import LoopSign

/// apptokens 同会话变体探针：改宣称 Mac 后 ec=-22410 时依次试不同 Mac 宣称形态。
final class AppTokenProbeTests: XCTestCase {
    private let windowsInfo = AnisetteClientInfo(
        clientInfo: "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.iTunes/12.12.4.1)>",
        userAgent: "akd/1.0 CFNetwork/808.1.4")
    private let macInfo = AnisetteClientInfo(
        clientInfo: "<Mac15,7> <macOS;27.0;26A5378j> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
        userAgent: "akd/1.0 CFNetwork/808.1.4")

    /// 0.4.1 收敛：非 Mac 身份只留现行分阶段宣称变体一个，不再多变体探针；
    /// 探针序列常量本身保留（形态校验），但不再被 appTokenVariants 选用。
    func testProbeVariantOrderAndShapes() {
        XCTAssertEqual(windowsInfo.appTokenVariants.map(\.name), ["mac15-mac-os-x"])
        let variants = AnisetteClientInfo.appTokenProbeVariants
        XCTAssertEqual(variants.map(\.name),
                       ["mac15-mac-os-x", "mac15-macos-spelling",
                        "macbookpro13-legacy", "macbookpro16-server-macos"])
        XCTAssertEqual(variants[0].info.clientInfo, AnisetteClientInfo.macClaimClientInfo)
        XCTAssertEqual(variants[0].info.userAgent, AnisetteClientInfo.macClaimUserAgent)
        XCTAssertFalse(variants[0].preserveSpelling)
        // 拼写变体必须原样发送，否则归一会把判别点抹掉。
        XCTAssertTrue(variants[1].info.clientInfo.contains("<macOS;"))
        XCTAssertTrue(variants[1].preserveSpelling)
        XCTAssertTrue(variants[2].info.clientInfo.contains("<MacBookPro13,3> <Mac OS X;26.6;25F84>"))
        XCTAssertEqual(variants[2].info.userAgent, "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0")
        XCTAssertTrue(variants[3].info.clientInfo.contains("<MacBookPro16,2> <Mac OS X;26.7.1;25G241>"))
        // 每个变体宣称的都是 Mac 类型。
        XCTAssertTrue(variants.allSatisfy { $0.info.kind == "macos" })
    }

    /// 原始 Mac 身份不探针：只试原始宣称一次，形态不变。
    func testMacIdentityDoesNotProbe() {
        let variants = macInfo.appTokenVariants
        XCTAssertEqual(variants.count, 1)
        XCTAssertEqual(variants[0].name, "original-mac")
        XCTAssertEqual(variants[0].info, macInfo)
    }

    /// 成功即停：第二个变体成功后不再尝试后续变体。
    func testProbeStopsAtFirstSuccess() async throws {
        var attempted: [String] = []
        let result = try await AppTokenProbe.run(variants: AnisetteClientInfo.appTokenProbeVariants) { variant in
            attempted.append(variant.name)
            if variant.name == "mac15-macos-spelling" { return "token" }
            throw AppleAuthError.server(code: -22410, message: "probe")
        }
        XCTAssertEqual(result, "token")
        XCTAssertEqual(attempted, ["mac15-mac-os-x", "mac15-macos-spelling"])
    }

    /// 全部失败返回最后一个变体的错误，且每个变体都试过一次。
    func testProbeReturnsLastErrorWhenAllFail() async {
        var attempted: [String] = []
        do {
            _ = try await AppTokenProbe.run(variants: AnisetteClientInfo.appTokenProbeVariants) { variant -> String in
                attempted.append(variant.name)
                throw AppleAuthError.server(code: attempted.count, message: variant.name)
            }
            XCTFail("应抛错")
        } catch let AppleAuthError.server(code, message) {
            XCTAssertEqual(code, 4)
            XCTAssertEqual(message, "macbookpro16-server-macos")
        } catch {
            XCTFail("错误类型不符：\(error)")
        }
        XCTAssertEqual(attempted.count, 4)
    }
}
