import Foundation
import Testing
import HachimanCorrelation
import HachimanDomain
import HachimanIPC
import HachimanNormalizer
import HachimanRules
import HachimanSensorReplay
import HachimanStore
@testable import HachimanDaemonCore

let repo = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
let badCDHash = "9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d"
let badSHA = "3b7e2f1c9a8d4e6f5a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f"

func exec(pid: Int64, ver: Int64, parent: (Int64, Int64) = (1, 1), path: String, cdhash: String? = nil, flags: Int64 = 0x1, team: String? = "ABCDE12345", t: String = "2026-11-27T10:00:00.000000Z") -> JSONValue {
    var p: [String: JSONValue] = ["pid": .int(pid), "pid_version": .int(ver), "uid": 501, "ppid": .int(parent.0), "signing_flags": .int(flags),
                                  "is_platform_binary": false, "executable_path": .string(path), "executable_basename": .string((path as NSString).lastPathComponent),
                                  "parent": ["pid": .int(parent.0), "pid_version": .int(parent.1)]]
    if let cdhash { p["cdhash"] = .string(cdhash) }
    if let team { p["team_id"] = .string(team); p["signing_id"] = "com.example.tool" }
    return ["kind": "process.exec", "occurred_at": .string(t), "process": .object(p),
            "actor": ["pid": .int(pid), "pid_version": .int(ver - 1)]]
}

func makePipeline(selfProcesses: Set<ProcessKey> = []) throws -> (DetectionPipeline, LocalStore) {
    let store = try LocalStore.inMemory()
    let bundle = try RuleBundle.decode(Data(contentsOf: repo.appending(path: "rules/dist/endpoint-rules.json")))
    let iocs = IOCLookup(sets: ["exec-cdhash": [badCDHash], "exec-sha256": [badSHA]])
    let caps: Set<String> = ["process.exec", "process.fork", "process.exit", "process.ancestry", "persistence.btm", "security.xprotect",
                             "security.gatekeeper", "security.tcc", "file.create", "file.write", "file.rename", "file.unlink", "process.hash_enrichment", "network.flow", "health"]
    let p = DetectionPipeline(store: store, rules: bundle.rules, deviceID: "dev-1", iocs: iocs, capabilities: caps,
                              agents: AgentIdentities([]), selfProcesses: selfProcesses, platform: .macos)
    return (p, store)
}

let now: Int64 = 1_795_773_700_000_000

@Suite("Detection pipeline")
struct PipelineTests {
    @Test func cdhashMatchCreatesOneAlertAndAckFollowsCommit() async throws {
        let (p, store) = try makePipeline()
        let replay = ReplayAdapter(events: [exec(pid: 600, ver: 2, path: "/Users/dev/Downloads/tool", cdhash: badCDHash)])
        for b in replay.batches() {
            let ack = try await p.ingest(b, nowMicros: now)
            #expect(ack.lastOrdinal == b.lastOrdinal)
        }
        #expect(try store.alertCount() == 1)
        #expect(try store.eventCount() == 1)
    }

    @Test func replayingTheSameBatchIsIdempotent() async throws {
        let (p, store) = try makePipeline()
        let b = ReplayAdapter(events: [exec(pid: 600, ver: 2, path: "/x/tool", cdhash: badCDHash)]).batches()[0]
        _ = try await p.ingest(b, nowMicros: now)
        let ack = try await p.ingest(b, nowMicros: now)  // retry after lost ack
        #expect(ack.lastOrdinal == b.lastOrdinal)
        #expect(try store.alertCount() == 1 && store.eventCount() == 1)
        #expect(await p.receiverStats.duplicates == 1)
    }

    @Test func lateSHA256JoinsTheOriginalExecWithoutSecondCount() async throws {
        let (p, store) = try makePipeline()
        let b = ReplayAdapter(events: [exec(pid: 700, ver: 2, path: "/x/tool2", cdhash: nil, team: nil)]).batches()[0]
        _ = try await p.ingest(b, nowMicros: now)
        #expect(try store.alertCount() == 0)  // CDHash absent, SHA-256 pending → unknown, not negative
        let eid = EventIDs.derive(bootID: b.bootID, session: b.session, ordinal: 1)
        try await p.ingestHashEnrichment(originalEventID: eid, sha256: badSHA, nowMicros: now + 1_000_000)
        try await p.ingestHashEnrichment(originalEventID: eid, sha256: badSHA, nowMicros: now + 2_000_000)  // duplicate delivery
        #expect(try store.alertCount() == 1)
        let alertID = try #require(try store.outboxMessages(state: .pending).first?.alertID)
        #expect(try store.alert(alertID)?.occurrenceCount == 1)
        #expect(try store.eventPayload(id: eid)?.resolve("process.sha256") == .string(badSHA))
    }

    @Test func lateEnrichmentForExpiredEventIsACoverageGap() async throws {
        let (p, store) = try makePipeline()
        try await p.ingestHashEnrichment(originalEventID: "6f1c102b-0000-8000-8000-000000000000", sha256: badSHA, nowMicros: now)
        #expect(try store.counter("enrichment_after_expiry") == 1)
        #expect(try store.alertCount() == 0)
    }

    @Test func selfGeneratedFileEventsAreSuppressedBeforePersistenceButExternalWritesAreNot() async throws {
        let me = ProcessKey(bootID: "boot-replay", pid: 77, pidVersion: 3)
        let (p, store) = try makePipeline(selfProcesses: [me])
        let selfWrite: JSONValue = ["kind": "file.write", "occurred_at": "2026-11-27T10:00:00.000000Z",
                                    "process": ["pid": 77, "pid_version": 3, "executable_path": "/Library/Hachiman/hachimand"],
                                    "target": ["path": "/Library/Application Support/Hachiman/daemon/hachiman.sqlite-wal", "action": "modified_close"]]
        let external: JSONValue = ["kind": "file.write", "occurred_at": "2026-11-27T10:00:01.000000Z",
                                   "process": ["pid": 90, "pid_version": 1, "executable_path": "/tmp/evil"],
                                   "target": ["path": "/Library/Application Support/Hachiman/daemon/hachiman.sqlite", "action": "modified_close"]]
        for b in ReplayAdapter(events: [selfWrite, external]).batches() { _ = try await p.ingest(b, nowMicros: now) }
        #expect(try store.eventCount() == 1)  // external write to Hachiman's own DB stays visible
        #expect(try store.counter("self_events_suppressed") == 1)
        #expect(try store.counter("events_lost") == 0)  // suppression is counted separately from loss
    }

    @Test func gapsAreRecordedNotHidden() async throws {
        let (p, store) = try makePipeline()
        let events = (0..<3).map { exec(pid: Int64(800 + $0), ver: 1, path: "/usr/bin/true\($0)") }
        let bs = ReplayAdapter(events: events).batches(maxBatch: 1)
        _ = try await p.ingest(bs[0], nowMicros: now)
        _ = try await p.ingest(bs[2], nowMicros: now)  // batch 2 lost in transit
        #expect(try store.counter("events_lost") == 1)
    }

    @Test func replaySourceRejectedInProductionMode() async throws {
        let (p, _) = try makePipeline()
        await p.setProductionMode(true)
        let b = ReplayAdapter(events: [exec(pid: 1, ver: 1, path: "/x")]).batches()[0]
        await #expect(throws: PipelineError.self) { try await p.ingest(b, nowMicros: now, source: "replay") }
    }

    @Test func newlyObservedOnlyOncePerExecutableIdentity() async throws {
        let (p, store) = try makePipeline()
        let events = [exec(pid: 900, ver: 1, path: "/private/tmp/build/a.out", flags: 0, team: nil),
                      exec(pid: 901, ver: 1, path: "/private/tmp/build/a.out", flags: 0, team: nil, t: "2026-11-27T10:00:05.000000Z")]
        for b in ReplayAdapter(events: events).batches() { _ = try await p.ingest(b, nowMicros: now) }
        let e1 = try store.eventPayload(id: EventIDs.derive(bootID: "boot-replay", session: "6f1c102b-0000-4000-8000-00000000beef", ordinal: 1))
        let e2 = try store.eventPayload(id: EventIDs.derive(bootID: "boot-replay", session: "6f1c102b-0000-4000-8000-00000000beef", ordinal: 2))
        #expect(e1?.resolve("process.is_newly_observed") == .bool(true))
        #expect(e2?.resolve("process.is_newly_observed") == .bool(false))
        #expect(e1?.resolve("process.signature_status") == "unsigned")
        #expect(try store.alertCount() == 1)  // EXEC-001 on both execs, aggregated into one hourly alert
    }
}

@Suite("Locally produced events (snapshots)")
struct LocalIngestTests {
    func item(_ sig: String, path: String = "/Users/dev/Library/Application Support/evil/agent") -> JSONValue {
        ["kind": "persistence.add", "occurred_at": "2026-11-27T10:00:00.000000Z",
         "persistence": ["type": "launch_agent", "plist_path": "/Users/dev/Library/LaunchAgents/com.evil.agent.plist", "label": "com.evil.agent",
                         "executable_path": .string(path), "executable_signature_status": .string(sig), "source": "snapshot"]]
    }

    @Test func unsignedPersistenceRaisesPERS001Once() async throws {
        let (p, store) = try makePipeline()
        try await p.ingestLocal([item("unsigned")], source: "snapshot", nowMicros: now)
        try await p.ingestLocal([item("unsigned")], source: "snapshot", nowMicros: now)  // same snapshot again
        let (alerts, _) = try store.listAlerts(status: nil, limit: 10, cursor: nil)
        #expect(alerts.map(\.ruleID) == ["PERS-001"])
        #expect(try store.eventCount() == 1)
    }

    @Test func signedPersistenceIsRecordedWithoutAlert() async throws {
        let (p, store) = try makePipeline()
        try await p.ingestLocal([item("valid", path: "/Applications/Zoom.app/Contents/MacOS/zoom")], source: "snapshot", nowMicros: now)
        #expect(try store.alertCount() == 0 && store.eventCount() == 1)
    }

    @Test func malformedLocalEventsAreCountedNotThrown() async throws {
        let (p, store) = try makePipeline()
        try await p.ingestLocal([["no_kind": true], ["kind": "persistence.add"]], source: "snapshot", nowMicros: now)
        #expect(try store.counter("events_decode_rejected") == 2)
    }
}

@Suite("Alerts carry the executable hash for response")
struct AlertTargetHashTests {
    @Test func persistenceAlertCarriesTheExecutableHash() async throws {
        let (p, store) = try makePipeline()
        let sha = String(repeating: "c", count: 64)
        let ev: JSONValue = ["kind": "persistence.add", "occurred_at": "2026-11-27T10:00:00.000000Z",
                             "persistence": ["type": "launch_agent", "label": "com.evil", "executable_path": "/Users/dev/evil",
                                             "executable_signature_status": "unsigned", "executable_sha256": .string(sha), "source": "snapshot"]]
        try await p.ingestLocal([ev], source: "snapshot", nowMicros: now)
        let msg = try #require(try store.outboxMessages(state: .pending).first)
        let alert = try StrictJSON.parse(Data(msg.payload.utf8))
        #expect(alert["target_sha256"] == .string(sha))
    }

    @Test func alertsWithoutAHashOmitTheField() async throws {
        let (p, store) = try makePipeline()
        let ev: JSONValue = ["kind": "persistence.add", "occurred_at": "2026-11-27T10:00:00.000000Z",
                             "persistence": ["type": "launch_agent", "label": "com.evil", "executable_path": "/private/tmp/x",
                                             "executable_signature_status": "unsigned", "source": "snapshot"]]
        try await p.ingestLocal([ev], source: "snapshot", nowMicros: now)
        let msg = try #require(try store.outboxMessages(state: .pending).first)
        #expect(try StrictJSON.parse(Data(msg.payload.utf8))["target_sha256"] == nil)
    }
}
