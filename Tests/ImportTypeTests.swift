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
        let systemIPA = UTType("com.apple.itunes.ipa")
        XCTAssertNotNil(systemIPA)
        if let systemIPA {
            XCTAssertTrue(type.conforms(to: systemIPA))
        }
    }

    func testIPAExtensionResolvesToDeclaredType() {
        let byExtension = UTType(filenameExtension: "ipa")
        XCTAssertEqual(byExtension?.identifier, "com.loopsign.ipa")
    }

    func testPickerContentTypes() {
        XCTAssertEqual(DocumentPickerService.Mode.ipa.contentTypes, [UTType.ipaArchive])
        XCTAssertEqual(DocumentPickerService.Mode.folder.contentTypes, [.folder])
        XCTAssertTrue(DocumentPickerService.Mode.ipa.asCopy)
        XCTAssertFalse(DocumentPickerService.Mode.folder.asCopy)
        XCTAssertTrue(DocumentPickerService.Mode.ipa.allowsMultipleSelection)
    }
}
