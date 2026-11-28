import Foundation
import Testing
import HachimanDomain
@testable import HachimanActions

private let repoRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
    .deletingLastPathComponent().deletingLastPathComponent()

@Suite("Console-signed content lists (cross-language fixture)")
struct ListVerifierTests {
    let f: JSONValue
    init() throws { f = try StrictJSON.parse(Data(contentsOf: repoRoot.appending(path: "rules/fixtures/actions/commands.json"))) }
    var verifier: ListVerifier {
        ListVerifier(pin: PinnedActionKey(keyID: f["key_id"]!.stringValue!, publicKey: Data(base64Encoded: f["public_key"]!.stringValue!)!,
                                          deploymentID: f["deployment_id"]!.stringValue!), deviceID: f["device_id"]!.stringValue!)
    }
    var lists: JSONValue { f["lists"]! }
    var now: Int64 { UTCTimestamp.parseMicros(lists["now"]!.stringValue!)! }

    func verdict(_ body: () throws -> Void) -> String {
        do { try body(); return "ok" } catch let e as CommandRejection { return e.rawValue } catch { return "other" }
    }

    @Test func manifestsReachTheirVerdicts() {
        for c in lists["manifests"]!.arrayValue! {
            let installed = c["installed"]?.intValue
            let v = verdict { _ = try verifier.verifyManifest(c["envelope"]!.canonicalData(), name: "adblock", installedVersion: installed) }
            #expect(v == c["expect"]!.stringValue!, "\(c["name"]!.stringValue!)")
        }
    }

    @Test func pagesReachTheirVerdicts() {
        for c in lists["pages"]!.arrayValue! {
            let v = verdict { _ = try verifier.verifyThreatPage(c["envelope"]!.canonicalData(), after: c["after"]!.stringValue!, nowMicros: now) }
            #expect(v == c["expect"]!.stringValue!, "\(c["name"]!.stringValue!)")
        }
    }

    @Test func chunksAssembleOnlyWhenTheyMatchTheManifest() throws {
        let valid = lists["manifests"]!.arrayValue!.first { $0["name"] == "valid" }!["envelope"]!.canonicalData()
        let m = try verifier.verifyManifest(valid, name: "adblock", installedVersion: nil)
        let parts = lists["parts"]!.arrayValue!.map { Data(base64Encoded: $0.stringValue!)! }
        let joined = try ListVerifier.assemble(parts, manifest: m)
        #expect(try JSONSerialization.jsonObject(with: joined) is [Any])
        var bad = parts
        bad[1] = Data(#""trigger":{"url-filter":".*"}}]"#.utf8)
        #expect(throws: CommandRejection.badSignature) { try ListVerifier.assemble(bad, manifest: m) }
        #expect(throws: CommandRejection.malformed) { try ListVerifier.assemble([parts[0]], manifest: m) }
    }

    @Test func pagesChainToTheNextCursor() throws {
        let first = lists["pages"]!.arrayValue!.first { $0["name"] == "first" }!["envelope"]!.canonicalData()
        let p = try verifier.verifyThreatPage(first, after: "", nowMicros: now)
        #expect(p.hosts == ["a.example", "b.example"] && p.next == "b.example")
    }
}
