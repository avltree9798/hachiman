import Foundation
import Testing
import HachimanDomain
@testable import HachimanActions

private let repoRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
    .deletingLastPathComponent().deletingLastPathComponent()

@Suite("Signed device policy (cross-language fixture)")
struct ConfigVerifierTests {
    let f: JSONValue
    init() throws { f = try StrictJSON.parse(Data(contentsOf: repoRoot.appending(path: "rules/fixtures/actions/commands.json"))) }
    var verifier: ConfigVerifier {
        ConfigVerifier(pin: PinnedActionKey(keyID: f["key_id"]!.stringValue!, publicKey: Data(base64Encoded: f["public_key"]!.stringValue!)!,
                                            deploymentID: f["deployment_id"]!.stringValue!), deviceID: f["device_id"]!.stringValue!)
    }
    var now: Int64 { UTCTimestamp.parseMicros(f["config_now"]!.stringValue!)! }
    func env(_ name: String) -> Data { f["configs"]!.arrayValue!.first { $0["name"]?.stringValue == name }!["envelope"]!.canonicalData() }

    @Test func everyCaseReachesItsVerdict() {
        for c in f["configs"]!.arrayValue! {
            let verdict: String
            do {
                _ = try verifier.verify(envelope: c["envelope"]!.canonicalData(), nowMicros: now, lastAppliedIssuedAt: nil)
                verdict = "ok"
            } catch let e as CommandRejection {
                verdict = e.rawValue
            } catch {
                verdict = "other"
            }
            #expect(verdict == c["expect"]!.stringValue!, "\(c["name"]!.stringValue!)")
        }
    }

    @Test func decodesSettings() throws {
        let c = try verifier.verify(envelope: env("valid"), nowMicros: now, lastAppliedIssuedAt: nil)
        #expect(c.scope == "default" && c.version == 3 && c.allowLiveShell)
        #expect(c.disabledRules == ["DEV-002"] && c.severityOverrides == ["EXEC-001": "high"])
        #expect(c.label == "default@3")
    }

    @Test func refusesRollbackToAnOlderPolicy() throws {
        let newer = try verifier.verify(envelope: env("newer"), nowMicros: now, lastAppliedIssuedAt: nil)
        #expect(throws: CommandRejection.replayed) {
            try verifier.verify(envelope: env("valid"), nowMicros: now, lastAppliedIssuedAt: newer.issuedAtMicros)
        }
        // Re-applying the same policy is fine (idempotent).
        _ = try verifier.verify(envelope: env("newer"), nowMicros: now, lastAppliedIssuedAt: newer.issuedAtMicros)
    }
}
