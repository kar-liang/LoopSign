import XCTest
import UniformTypeIdentifiers
@testable import LoopSign

/// IPA 导入类型回归测试：2026-12-18 真机「点 IPA 无反应」——
/// 类型未在 Info.plist 声明时，文档选择器会把 IPA 当不可选文件。
final class ImportTypeTests: XCTestCase {
    func testIPAArchiveTypeResolves() {
        let type = UTType.ipaArchive
        XCTAssertEqual(type.identifier, "com.apple.itunes.ipa")
        XCTAssertTrue(type.conforms(to: .archive))
        XCTAssertTrue(type.conforms(to: .data))
    }

    func testIPAExtensionResolvesToDeclaredType() {
        let byExtension = UTType(filenameExtension: "ipa")
        XCTAssertEqual(byExtension?.identifier, "com.apple.itunes.ipa")
    }

    func testPickerContentTypes() {
        XCTAssertTrue(DocumentPickerPresenter.Mode.ipa.contentTypes.contains(UTType.ipaArchive))
        XCTAssertEqual(DocumentPickerPresenter.Mode.folder.contentTypes, [.folder])
    }
}
