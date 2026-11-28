import Foundation
import Testing
import HachimanActions
import HachimanDomain
import HachimanResponse
import HachimanStore
import HachimanSync
@testable import HachimanDaemonCore

private extension JSONValue {
    func canonicalString() -> String { String(decoding: canonicalData(), as: UTF8.self) }
}

private let repoRoot = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
    .deletingLastPathComponent().deletingLastPathComponent()
private func fixture() throws -> JSONValue { try StrictJSON.parse(Data(contentsOf: repoRoot.appending(path: "rules/fixtures/actions/commands.json"))) }
private func envelope(_ f: JSONValue, _ name: String) -> JSONValue { f["cases"]!.arrayValue!.first { $0["name"]?.stringValue == name }!["envelope"]! }
private func seconds(_ f: JSONValue, _ key: String) -> Int64 { UTCTimestamp.parseMicros(f[key]!.stringValue!)! / 1_000_000 }
private func keyResponse(_ f: JSONValue) -> String {
    JSONValue.object(["key_id": f["key_id"]!, "public_key": f["public_key"]!, "deployment_id": f["deployment_id"]!]).canonicalString()
}

private func enrolledLink(_ t: ScriptedTransport, store: LocalStore) async throws -> FleetLink {
    let link = try makeLink(t, store: store)
    try await link.configure(baseURL: "https://hachiman.example.com")
    t.responses = [(201, #"{"device_id":"\#(deviceUUID)","credential":"\#(goodCredential)"}"#)]
    try await link.enrol(token: "hme_" + String(repeating: "a", count: 43))
    return link
}

final class FakeIsolation: IsolationControlling, @unchecked Sendable {
    private let lock = NSLock()
    private(set) var calls: [String] = []
    func isolate(_ ctx: ActionContext) async throws { lock.withLock { calls.append("isolate:\(ctx.trust.consoleHost)") } }
    func release(_ ctx: ActionContext) async throws { lock.withLock { calls.append("release") } }
}

private func results(_ t: ScriptedTransport) -> [(path: String, body: JSONValue)] {
    t.requests.filter { $0.url.path.hasSuffix("/result") }.map { ($0.url.path, try! StrictJSON.parse($0.body!)) }
}

@Suite("Response actions on the Mac")
struct CommandProcessingTests {
    @Test func pinsKeyPollsVerifiesExecutesAndReports() async throws {
        let f = try fixture()
        let t = ScriptedTransport()
        let store = try LocalStore.inMemory()
        let link = try await enrolledLink(t, store: store)
        let health = HealthMonitor()
        let executor = CommandExecutor(store: store, health: health, link: link, isolation: UnavailableIsolation(), responder: UnavailableResponder())
        let items = JSONValue.object(["items": .array([envelope(f, "valid_collect"), envelope(f, "tampered_payload"), envelope(f, "valid_kill")])])
        t.responses = [(200, keyResponse(f)), (200, items.canonicalString()), (200, "{}"), (200, "{}"), (200, "{}")]
        let handled = await executor.pollAndRun(nowMicros: UTCTimestamp.parseMicros(f["now_valid"]!.stringValue!)!)
        #expect(handled == 3)
        #expect(Array(t.requests.map(\.url.path).dropFirst().prefix(2)) == ["/api/v1/device/action-key", "/api/v1/device/commands"])  // after the enrol call
        let r = results(t)
        #expect(r.count == 3)
        #expect(r[0].body["status"] == "succeeded" && r[0].body["output"]?["agent"]?["platform"] == "macos")
        #expect(r[1].body["status"] == "rejected" && r[1].body["detail"] == "bad_signature")
        #expect(r[2].body["status"] == "rejected" && r[2].body["detail"] == "sensor_unavailable")
        // The key is pinned once; a later key from the server is ignored.
        #expect(try await link.actionPin()?.keyID == "act-1")
    }

    /// The console's signing key was replaced: commands fail until a local admin re-pins.
    @Test func repinReplacesTheKeyOnlyWhenAskedLocally() async throws {
        let f = try fixture()
        let t = ScriptedTransport()
        let store = try LocalStore.inMemory()
        let link = try await enrolledLink(t, store: store)
        let other = Data(repeating: 7, count: 32).base64EncodedString()
        let replaced = JSONValue.object(["key_id": f["key_id"]!, "public_key": .string(other), "deployment_id": f["deployment_id"]!]).canonicalString()
        t.responses = [(200, replaced)]
        _ = try await link.ensureActionPin()
        let wrong = try #require(try await link.actionPin())
        // Asking again never swaps the key behind the admin's back.
        #expect(try await link.ensureActionPin() == wrong)
        t.responses = [(200, keyResponse(f))]
        let r = try await link.repin()
        #expect(r.changed && r.oldFingerprint == FleetLink.fingerprint(wrong.publicKey))
        #expect(try await link.actionPin()?.publicKey == Data(base64Encoded: f["public_key"]!.stringValue!))
        #expect(r.newFingerprint.split(separator: " ").count == 8)
        t.responses = [(200, keyResponse(f))]
        #expect(try await link.repin().changed == false)
    }

    @Test func replayedCommandIsRejectedAndNeverRunsTwice() async throws {
        let f = try fixture()
        let t = ScriptedTransport()
        let store = try LocalStore.inMemory()
        let link = try await enrolledLink(t, store: store)
        let iso = FakeIsolation()
        let executor = CommandExecutor(store: store, health: HealthMonitor(), link: link, isolation: iso, responder: UnavailableResponder())
        let now = UTCTimestamp.parseMicros(f["now_valid"]!.stringValue!)!
        let one = JSONValue.object(["items": .array([envelope(f, "valid_collect")])]).canonicalString()
        t.responses = [(200, keyResponse(f)), (200, one), (200, "{}")]
        _ = await executor.pollAndRun(nowMicros: now)
        t.responses = [(200, one), (200, "{}")]
        _ = await executor.pollAndRun(nowMicros: now)
        let r = results(t)
        #expect(r.map { $0.body["status"]?.stringValue } == ["succeeded", "rejected"])
        #expect(r[1].body["detail"] == "replayed")
    }

    @Test func wrongDeploymentKeyIsRejected() async throws {
        let f = try fixture()
        let t = ScriptedTransport()
        let store = try LocalStore.inMemory()
        let link = try await enrolledLink(t, store: store)
        let executor = CommandExecutor(store: store, health: HealthMonitor(), link: link, isolation: UnavailableIsolation(), responder: UnavailableResponder())
        let one = JSONValue.object(["items": .array([envelope(f, "other_deployment")])]).canonicalString()
        t.responses = [(200, keyResponse(f)), (200, one), (200, "{}")]
        _ = await executor.pollAndRun(nowMicros: UTCTimestamp.parseMicros(f["now_valid"]!.stringValue!)!)
        #expect(results(t).first?.body["detail"] == "wrong_deployment")
    }

    @Test func malformedKeyIsNeverPinned() async throws {
        let t = ScriptedTransport()
        let store = try LocalStore.inMemory()
        let link = try await enrolledLink(t, store: store)
        for bad in [#"{"key_id":"k","public_key":"AAAA","deployment_id":"d"}"#, #"{"key_id":"","public_key":"\#(Data(count: 32).base64EncodedString())","deployment_id":"d"}"#, "[]"] {
            t.responses = [(200, bad)]
            await #expect(throws: FleetError.self) { try await link.ensureActionPin() }
        }
        #expect(try await link.actionPin() == nil)
    }

    @Test func unenrolForgetsThePin() async throws {
        let f = try fixture()
        let t = ScriptedTransport()
        let store = try LocalStore.inMemory()
        let link = try await enrolledLink(t, store: store)
        t.responses = [(200, keyResponse(f))]
        _ = try await link.ensureActionPin()
        try await link.unenrol()
        #expect(try await link.actionPin() == nil)
    }

    @Test func diagnosticsAreBoundedAndContainNoSecrets() async throws {
        let t = ScriptedTransport()
        let store = try LocalStore.inMemory()
        let link = try await enrolledLink(t, store: store)
        let out = await CommandExecutor(store: store, health: HealthMonitor(), link: link, isolation: UnavailableIsolation(), responder: UnavailableResponder())
            .diagnostics()
        let text = out.canonicalString()
        #expect(text.utf8.count < 32 * 1024)
        #expect(!text.contains("hmd_") && !text.contains(goodCredential))
        #expect(out["protection"]?["status"] != nil && out["store"]?["events"] != nil)
    }

    @Test func isolationGoesThroughTheController() async throws {
        let iso = FakeIsolation()
        let t = ScriptedTransport()
        let store = try LocalStore.inMemory()
        let link = try await enrolledLink(t, store: store)
        let executor = CommandExecutor(store: store, health: HealthMonitor(), link: link, isolation: iso, responder: UnavailableResponder())
        let pin = PinnedActionKey(keyID: "k", publicKey: Data(count: 32), deploymentID: "d")
        let ctx = ActionContext(envelope: Data("{}".utf8), trust: RootTrust(pin: pin, deviceID: deviceUUID, consoleHost: "hachiman.example.com"))
        let (status, _, _) = await executor.execute(.isolate, ctx)
        #expect(status == "succeeded" && iso.calls == ["isolate:hachiman.example.com"])
    }
}


@Suite("Privileged component replies")
struct PrivilegedReplyTests {
    @Test func mapsRepliesToOutcomes() {
        #expect(throws: Never.self) { try PrivilegedComponentClient.interpret(Data(#"{"detail":"ok","status":"succeeded"}"#.utf8), unavailable: "x") }
        #expect(throws: ResponseError.unavailable("replayed")) { try PrivilegedComponentClient.interpret(Data(#"{"detail":"replayed","status":"rejected"}"#.utf8), unavailable: "x") }
        #expect(throws: ResponseError.failed("hash_mismatch")) { try PrivilegedComponentClient.interpret(Data(#"{"detail":"hash_mismatch","status":"failed"}"#.utf8), unavailable: "x") }
        #expect(throws: ResponseError.unavailable("sensor_unavailable")) { try PrivilegedComponentClient.interpret(nil, unavailable: "sensor_unavailable") }
        #expect(throws: ResponseError.unavailable("sensor_unavailable")) { try PrivilegedComponentClient.interpret(Data("junk".utf8), unavailable: "sensor_unavailable") }
    }
}

@Suite("Live shell gating in the daemon")
struct ShellGatingTests {
    final class FakeShell: ShellLaunching, @unchecked Sendable {
        private let lock = NSLock()
        private(set) var opened = 0
        func open(_ ctx: ActionContext) async throws { lock.withLock { opened += 1 } }
    }

    @Test func shellNeedsTheAppliedPolicyToAllowIt() async throws {
        let t = ScriptedTransport()
        let store = try LocalStore.inMemory()
        let link = try makeLink(t, store: store)
        let pin = PinnedActionKey(keyID: "k", publicKey: Data(count: 32), deploymentID: "d")
        let ctx = ActionContext(envelope: Data("{}".utf8), trust: RootTrust(pin: pin, deviceID: deviceUUID, consoleHost: "h.example"))
        let shell = FakeShell()
        let denied = CommandExecutor(store: store, health: HealthMonitor(), link: link, isolation: UnavailableIsolation(), responder: UnavailableResponder(),
                                     shell: shell, shellAllowed: { false })
        let (s1, d1, _) = await denied.execute(.shellOpen(sessionID: deviceUUID, maxSeconds: 600), ctx)
        #expect(s1 == "rejected" && d1 == "shell_not_allowed_by_policy" && shell.opened == 0)
        let allowed = CommandExecutor(store: store, health: HealthMonitor(), link: link, isolation: UnavailableIsolation(), responder: UnavailableResponder(),
                                      shell: shell, shellAllowed: { true })
        let (s2, _, _) = await allowed.execute(.shellOpen(sessionID: deviceUUID, maxSeconds: 600), ctx)
        #expect(s2 == "succeeded" && shell.opened == 1)
    }
}
