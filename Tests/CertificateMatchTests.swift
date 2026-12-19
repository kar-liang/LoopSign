import XCTest
@testable import LoopSign

/// 证书公钥匹配（0.1.29）：CSR 已建证但响应丢内容时，按公钥从证书列表找回。
final class CertificateMatchTests: XCTestCase {
    // openssl 生成的自签 RSA 证书与其 PKCS#1 公钥 DER（测试向量）
    private let certDER = Data(base64Encoded: "MIIDDzCCAfegAwIBAgIUGkhheS7tE62J4209whc/D5GowbUwDQYJKoZIhvcNAQELBQAwFzEVMBMGA1UEAwwMTG9vcFNpZ25UZXN0MB4XDTI2MTIxODE0NTIxMloXDTI3MTIxODE0NTIxMlowFzEVMBMGA1UEAwwMTG9vcFNpZ25UZXN0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnGLjBs5pWuWp3OH9N2xaAJ+foQpjMgVo841kfo8XujuEWKAunfU2UbF7qgzhUe8smUHqguvWtgn7NfitjgAd3/lxrGSQg+Jt0GBr2PONzSnlETA+5EaCCDP3YiK7dkGaBBtc09Ooj+R9YyAWpRC1vuzfiNXKY8pkGaEwX1yPdrhnRwVlmMswJ7b2jW26tkyVSD6jurkp+hr0KOCZtntxlHzdV7nbo5F7jwIRK8+sKwUBl0Nbx0+rAFWALLjTPR7B4++TuuC/HBUu1mT/cgND/DfG9A+RnQbuGiRxtu+KXbn53SgUeuOJLAplRolkoYiHNTDPvYAe/JoNT4S4755qhQIDAQABo1MwUTAdBgNVHQ4EFgQUMPEcwGY9PeZsqLKHsxr2ydmX8wkwHwYDVR0jBBgwFoAUMPEcwGY9PeZsqLKHsxr2ydmX8wkwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAh8QyyKv6agX1xHc9qz9b8NKWCqX84yhyGu/aLQvymZSGvPDuywCQyPc28+UuV657U+rXO4gcR5tuN8zFEeEb3dD/6aXLJ1NFH6o1P9R4rEsCyRojasgMzZ2r2PZZVbNpgtUg5S1W/8WzBJ3ho28NHtXJS64ejsDby3sxQIUIQoWsQIuNkZQZXlWjOhUNneuy6bcon/du2bUWSx+TWs3gv+gGKAIKqoBi+0oiqWo5y6MwvdhZ3zKWKDNCfrWls3dE1elb27ks5LLCHm+OY+T5OimRfe3GJQzry9C2ri0zSg/KA4AU0rmd+7tBI9PW/g+5e3gl8WYvumlOI6jIbsw5IQ==")!
    private let publicDER = Data(base64Encoded: "MIIBCgKCAQEAnGLjBs5pWuWp3OH9N2xaAJ+foQpjMgVo841kfo8XujuEWKAunfU2UbF7qgzhUe8smUHqguvWtgn7NfitjgAd3/lxrGSQg+Jt0GBr2PONzSnlETA+5EaCCDP3YiK7dkGaBBtc09Ooj+R9YyAWpRC1vuzfiNXKY8pkGaEwX1yPdrhnRwVlmMswJ7b2jW26tkyVSD6jurkp+hr0KOCZtntxlHzdV7nbo5F7jwIRK8+sKwUBl0Nbx0+rAFWALLjTPR7B4++TuuC/HBUu1mT/cgND/DfG9A+RnQbuGiRxtu+KXbn53SgUeuOJLAplRolkoYiHNTDPvYAe/JoNT4S4755qhQIDAQAB")!

    func testMatchingPublicKey() {
        XCTAssertTrue(SigningIdentityService.certificateMatches(certDER: certDER, publicKeyDER: publicDER))
    }

    func testMismatchedPublicKey() {
        var wrong = publicDER
        wrong[wrong.count - 1] ^= 0xFF
        XCTAssertFalse(SigningIdentityService.certificateMatches(certDER: certDER, publicKeyDER: wrong))
    }

    func testGarbageCertificate() {
        XCTAssertFalse(SigningIdentityService.certificateMatches(certDER: Data([0x30, 0x03, 0x02, 0x01, 0x05]), publicKeyDER: publicDER))
    }
}
