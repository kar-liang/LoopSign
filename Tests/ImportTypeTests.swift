import XCTest
import UniformTypeIdentifiers
@testable import LoopSign

/// IPA 导入类型回归测试：2026-12-18 真机「点 IPA 无反应」三轮定位——
/// 病根是用 UTImportedTypeDeclarations 重声明系统类型 com.apple.itunes.ipa，
/// 类型匹配被毒化。对照 Feather：自有导出类型 com.loopsign.ipa，
/// 归属 com.apple.itunes.ipa + public.data。
final class ImportTypeTests: XCTestCase {
    func testIPAArchiveTypeResolves() {
        let type = UTType.ipaArchive
        XCTAssertEqual(type.identifier, "com.loopsign.ipa")
        XCTAssertTrue(type.conforms(to: .data))
        // com.apple.itunes.ipa 在 iOS 上不是系统注册类型（UTType(identifier:) 返回 nil，
        // 2026-12-18 CircleCI 实测），导出声明里写它作父类型只是与 Feather 对齐的
        // 兼容写法，不做存在性断言。
    }

    func testIPAExtensionResolvesToDeclaredType() {
        let byExtension = UTType(filenameExtension: "ipa")
        XCTAssertEqual(byExtension?.identifier, "com.loopsign.ipa")
    }

    func testPickerContentTypes() {
        let types = DocumentPickerService.Mode.ipa.contentTypes
        // 首选类型打头（与 Feather 一致），自有导出类型与 public.data 兜底。
        XCTAssertEqual(types.first?.identifier, UTType(filenameExtension: "ipa")?.identifier)
        XCTAssertTrue(types.contains(UTType.ipaArchive))
        XCTAssertTrue(types.contains(.data))
        XCTAssertEqual(DocumentPickerService.Mode.folder.contentTypes, [.folder])
        XCTAssertTrue(DocumentPickerService.Mode.ipa.asCopy)
        XCTAssertFalse(DocumentPickerService.Mode.folder.asCopy)
        XCTAssertTrue(DocumentPickerService.Mode.ipa.allowsMultipleSelection)
    }
}
