import Foundation
import Testing
import HachimanDomain
@testable import HachimanActions

private let repoRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
    .deletingLastPathComponent().deletingLastPathComponent()

@Suite("Signed live-shell input (cross-language fixture)")
struct ShellInputVerifierTests {
    let f: JSONValue
    init() throws { f = try StrictJSON.parse(Data(contentsOf: repoRoot.appending(path: "rules/fixtures/actions/commands.json"))) }
    var pin: PinnedActionKey {
        PinnedActionKey(keyID: f["key_id"]!.stringValue!, publicKey: Data(base64Encoded: f["public_key"]!.stringValue!)!, deploymentID: f["deployment_id"]!.stringValue!)
    }
    var verifier: ShellInputVerifier {
        ShellInputVerifier(pin: pin, deviceID: f["device_id"]!.stringValue!, sessionID: f["shell"]!["session_id"]!.stringValue!)
    }
    func env(_ name: String) -> Data { f["shell"]!["inputs"]!.arrayValue!.first { $0["name"]?.stringValue == name }!["envelope"]!.canonicalData() }

    @Test func verdicts() {
        for c in f["shell"]!["inputs"]!.arrayValue! {
            let verdict: String
            do { _ = try verifier.verify(envelope: c["envelope"]!.canonicalData(), expectedSeq: 1); verdict = "ok" }
            catch let e as CommandRejection { verdict = e.rawValue }
            catch { verdict = "other" }
            let expected = c["name"]!.stringValue! == "resize" ? "out_of_order" : c["expect"]!.stringValue!  // seq 2 when 1 is expected
            #expect(verdict == expected, "\(c["name"]!.stringValue!)")
        }
    }

    @Test func decodesDataAndResizeInOrder() throws {
        #expect(try verifier.verify(envelope: env("first"), expectedSeq: 1) == .data(Data("id\n".utf8)))
        #expect(try verifier.verify(envelope: env("resize"), expectedSeq: 2) == .resize(cols: 120, rows: 40))
        #expect(throws: CommandRejection.outOfOrder) { try verifier.verify(envelope: env("first"), expectedSeq: 2) }  // replay
    }

    @Test func shellOpenCommandIsTyped() throws {
        let c = f["cases"]!.arrayValue!.first { $0["name"]?.stringValue == "valid_shell_open" }!
        let v = try CommandVerifier(pin: pin, deviceID: f["device_id"]!.stringValue!)
            .verify(envelope: c["envelope"]!.canonicalData(), nowMicros: UTCTimestamp.parseMicros(f["now_valid"]!.stringValue!)!, seen: { _ in false })
        #expect(v.action == .shellOpen(sessionID: f["shell"]!["session_id"]!.stringValue!, maxSeconds: 1800))
    }
}
