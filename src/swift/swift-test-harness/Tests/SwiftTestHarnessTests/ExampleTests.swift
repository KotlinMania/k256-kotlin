#if canImport(Testing)
import Testing
import K256

@Suite("K256 Swift Export Tests")
struct K256CryptoExportTests {
    @Test("K256 curve constants and generator export cleanly to Swift")
    func testK256ExportSurface() throws {
        #expect(Secp256k1.shared.FIELD_BYTES_SIZE == 32)
        #expect(Secp256k1.shared.OID == "1.3.132.0.10")
        #expect(Secp256k1.shared.CRV == "secp256k1")
        let gen = ProjectivePoint.Companion.shared.GENERATOR
        let doubled = gen.double().toAffine()
        #expect(!doubled.isIdentity())
    }
}
#elseif canImport(XCTest)
import XCTest
import K256

final class K256CryptoExportTests: XCTestCase {
    func testK256ExportSurface() throws {
        XCTAssertEqual(Secp256k1.shared.FIELD_BYTES_SIZE, 32)
        XCTAssertEqual(Secp256k1.shared.OID, "1.3.132.0.10")
        XCTAssertEqual(Secp256k1.shared.CRV, "secp256k1")
        let gen = ProjectivePoint.Companion.shared.GENERATOR
        let doubled = gen.double().toAffine()
        XCTAssertFalse(doubled.isIdentity())
    }
}
#endif
