import Foundation
import Testing
import HachimanDomain
@testable import HachimanActions

private let repoRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
    .deletingLastPathComponent().deletingLastPathComponent()

private struct Fixture {
    let json: JSONValue
    init() throws { json = try StrictJSON.parse(Data(contentsOf: repoRoot.appending(path: "rules/fixtures/actions/commands.json"))) }
    var pin: PinnedActionKey {
        PinnedActionKey(keyID: json["key_id"]!.stringValue!, publicKey: Data(base64Encoded: json["public_key"]!.stringValue!)!,
                        deploymentID: json["deployment_id"]!.stringValue!)
    }
    var verifier: CommandVerifier { CommandVerifier(pin: pin, deviceID: json["device_id"]!.stringValue!) }
    func micros(_ key: String) -> Int64 { UTCTimestamp.parseMicros(json[key]!.stringValue!)! }
    func envelope(_ name: String) -> Data {
        let c = json["cases"]!.arrayValue!.first { $0["name"]?.stringValue == name }!
        return c["envelope"]!.canonicalData()
    }
    var cases: [(name: String, envelope: Data, expect: String)] {
        json["cases"]!.arrayValue!.map { ($0["name"]!.stringValue!, $0["envelope"]!.canonicalData(), $0["expect"]!.stringValue!) }
    }
}

@Suite("Signed command verification (cross-language fixture)")
struct CommandVerifierTests {
    @Test func everyFixtureCaseReachesItsExpectedVerdict() throws {
        let f = try Fixture()
        #expect(f.cases.count >= 15)
        for c in f.cases {
            let verdict: String
            do {
                _ = try f.verifier.verify(envelope: c.envelope, nowMicros: f.micros("now_valid"), seen: { _ in false })
                verdict = "ok"
            } catch let e as CommandRejection {
                verdict = e.rawValue
            }
            #expect(verdict == c.expect, "\(c.name)")
        }
    }

    @Test func decodesTypedActions() throws {
        let f = try Fixture()
        let now = f.micros("now_valid")
        let kill = try f.verifier.verify(envelope: f.envelope("valid_kill"), nowMicros: now, seen: { _ in false })
        #expect(kill.action == .killProcess(pid: 4242, startTimeMicros: 1_764_331_200_000_000))
        let q = try f.verifier.verify(envelope: f.envelope("valid_quarantine"), nowMicros: now, seen: { _ in false })
        #expect(q.action == .quarantineFile(path: "/Users/a/Downloads/x.dmg", sha256: String(repeating: "ab", count: 32)))
        #expect(q.reason == "triage" && q.notAfterMicros - q.issuedAtMicros == 600_000_000)
    }

    @Test func timeWindowAndReplay() throws {
        let f = try Fixture()
        let env = f.envelope("valid_collect")
        #expect(throws: CommandRejection.expired) { try f.verifier.verify(envelope: env, nowMicros: f.micros("now_expired"), seen: { _ in false }) }
        #expect(throws: CommandRejection.notYetValid) { try f.verifier.verify(envelope: env, nowMicros: f.micros("now_too_early"), seen: { _ in false }) }
        let ok = try f.verifier.verify(envelope: env, nowMicros: f.micros("now_valid"), seen: { _ in false })
        #expect(throws: CommandRejection.replayed) { try f.verifier.verify(envelope: env, nowMicros: f.micros("now_valid"), seen: { $0 == ok.id }) }
    }

    @Test func rejectsGarbageWithoutCrashing() throws {
        let f = try Fixture()
        for junk in ["", "null", "[]", "{}", #"{"key_id":"act-1","payload":"","signature":""}"#, String(repeating: "{", count: 5000)] {
            #expect(throws: CommandRejection.self) { try f.verifier.verify(envelope: Data(junk.utf8), nowMicros: 0, seen: { _ in false }) }
        }
        #expect(throws: CommandRejection.malformed) {
            try f.verifier.verify(envelope: Data(repeating: 0x20, count: 70_000), nowMicros: 0, seen: { _ in false })
        }
    }

    @Test func protectedPathsMatchTheCloudList() throws {
        // The device enforces the same protected locations as the cloud, independently.
        let py = try String(contentsOf: repoRoot.appending(path: "cloud/src/services/commands.py"), encoding: .utf8)
        for p in ActionValidation.protectedPrefixes { #expect(py.contains("\"\(p)\""), "\(p)") }
        let count = py.components(separatedBy: "PROTECTED_PREFIXES = (")[1].components(separatedBy: ")")[0].components(separatedBy: "\"/").count - 1
        #expect(count == ActionValidation.protectedPrefixes.count)
    }
}
