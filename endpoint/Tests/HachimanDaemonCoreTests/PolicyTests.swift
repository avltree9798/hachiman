import Foundation
import Testing
import HachimanActions
import HachimanDomain
import HachimanSensorReplay
import HachimanStore
import HachimanSync
@testable import HachimanDaemonCore

private func fixture() throws -> JSONValue { try StrictJSON.parse(Data(contentsOf: repo.appending(path: "rules/fixtures/actions/commands.json"))) }
private func config(_ f: JSONValue, _ name: String) -> JSONValue { f["configs"]!.arrayValue!.first { $0["name"]?.stringValue == name }!["envelope"]! }
private func s(_ v: JSONValue) -> String { String(decoding: v.canonicalData(), as: UTF8.self) }

@Suite("Policy applied to detection")
struct PipelinePolicyTests {
    func ingestBadExec(_ p: DetectionPipeline) async throws {
        for b in ReplayAdapter(events: [exec(pid: 600, ver: 2, path: "/Users/dev/Downloads/tool", cdhash: badCDHash)]).batches() {
            _ = try await p.ingest(b, nowMicros: now)
        }
    }

    @Test func disabledRulesDoNotAlert() async throws {
        let (p, store) = try makePipeline()
        await p.applyPolicy(disabledRules: ["EXEC-003"], severityOverrides: [:])
        try await ingestBadExec(p)
        #expect(try store.alertCount() == 0)
    }

    @Test func severityOverridesApplyToNewAlerts() async throws {
        let (p, store) = try makePipeline()
        await p.applyPolicy(disabledRules: [], severityOverrides: ["EXEC-003": "critical", "BOGUS": "nope"])
        try await ingestBadExec(p)
        let (alerts, _) = try store.listAlerts(status: nil, limit: 10, cursor: nil)
        #expect(alerts.first?.ruleID == "EXEC-003" && alerts.first?.severity == .critical)
    }
}

@Suite("Policy refresh from the console")
struct PolicyApplierTests {
    func setup() async throws -> (ScriptedTransport, LocalStore, FleetLink, DetectionPipeline, JSONValue) {
        let f = try fixture()
        let t = ScriptedTransport()
        let (pipeline, store) = try makePipeline()
        let link = try makeLink(t, store: store)
        try await link.configure(baseURL: "https://hachiman.example.com")
        t.responses = [(201, #"{"device_id":"\#(deviceUUID)","credential":"\#(goodCredential)"}"#)]
        try await link.enrol(token: "hme_" + String(repeating: "a", count: 43))
        t.responses = [(200, s(["key_id": f["key_id"]!, "public_key": f["public_key"]!, "deployment_id": f["deployment_id"]!]))]
        _ = try await link.ensureActionPin()
        return (t, store, link, pipeline, f)
    }

    @Test func verifiesPersistsAppliesAndRefusesRollback() async throws {
        let (t, store, link, pipeline, f) = try await setup()
        let now = UTCTimestamp.parseMicros(f["config_now"]!.stringValue!)!
        let applier = PolicyApplier(store: store, link: link, pipeline: pipeline)
        t.responses = [(200, s(config(f, "newer")))]
        #expect(await applier.refresh(nowMicros: now) == "applied")
        let applied = await applier.current
        #expect(applied?.label == "default@4" && applied?.allowLiveShell == false)
        t.responses = [(200, s(config(f, "valid")))]  // older issued_at
        #expect(await applier.refresh(nowMicros: now) == "replayed")
        #expect(await applier.current?.version == 4)
        // Survives a daemon restart.
        let restarted = PolicyApplier(store: store, link: link, pipeline: pipeline)
        await restarted.restore()
        #expect(await restarted.current?.label == "default@4")
    }

    @Test func badPolicyIsNeverApplied() async throws {
        let (t, store, link, pipeline, f) = try await setup()
        let applier = PolicyApplier(store: store, link: link, pipeline: pipeline)
        t.responses = [(200, s(config(f, "other_device")))]
        #expect(await applier.refresh(nowMicros: UTCTimestamp.parseMicros(f["config_now"]!.stringValue!)!) == "wrong_device")
        #expect(await applier.current == nil)
    }
}
