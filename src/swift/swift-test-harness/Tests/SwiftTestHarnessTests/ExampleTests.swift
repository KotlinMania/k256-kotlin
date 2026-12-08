#if canImport(Testing)
import Testing
import K256

@Suite("K256 Swift Export Tests")
struct K256ExportTests {
    @Test("K256 swift module imported cleanly")
    func testSwiftModuleLoads() throws {
        #expect(Bool(true), "K256 swift module imported cleanly")
    }
}
#elseif canImport(XCTest)
import XCTest
import K256

final class K256ExportTests: XCTestCase {
    func testSwiftModuleLoads() throws {
        XCTAssertTrue(true, "K256 swift module imported cleanly")
    }
}
#endif
