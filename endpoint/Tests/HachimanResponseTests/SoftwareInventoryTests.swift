import Foundation
import Testing
import HachimanDomain
@testable import HachimanResponse

@Suite("Software inventory")
struct SoftwareInventoryTests {
    @Test func listsInstalledAppsWithSigningAndNotarization() throws {
        let inv = SoftwareInventory.collect(roots: ["/System/Applications"])  // always present on macOS
        let strings = inv["strings"]!.arrayValue!.compactMap(\.stringValue)
        #expect(inv["columns"]!.arrayValue!.compactMap(\.stringValue) == ["name", "bundle_id", "version", "path", "team_id", "signature", "notarized"])
        let rows = inv["apps"]!.arrayValue!.compactMap(\.arrayValue)
        #expect(rows.count >= 10)
        let calc = try #require(rows.first { r in r[1].intValue.map { strings[Int($0)] } == "com.apple.calculator" })
        #expect(calc[5].intValue.map { strings[Int($0)] } == "apple")
        #expect(inv.canonicalData().count < 250 * 1024)
    }

    @Test func toleratesMissingAndJunkRoots() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory()).appending(path: "hm-sw-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir.appending(path: "Broken.app"), withIntermediateDirectories: true)
        let inv = SoftwareInventory.collect(roots: [dir.path, "/nonexistent-\(UUID().uuidString)"])
        let rows = inv["apps"]!.arrayValue!
        #expect(rows.count == 1)  // listed, with unknowns, never crashing
    }
}
