import Foundation
import Testing
import HachimanDomain
import HachimanResponse
import HachimanStore
@testable import HachimanDaemonCore

private func item(_ label: String, sig: String = "valid", sha: String = String(repeating: "a", count: 64),
                  exe: String = "/Applications/X.app/Contents/MacOS/x") -> PersistenceItem {
    PersistenceItem(plistPath: "/Library/LaunchAgents/\(label).plist", type: "launch_agent", label: label, executablePath: exe,
                    signatureStatus: sig, teamID: sig == "valid" ? "ABCDE12345" : nil, plistSHA256: sha)
}

@Suite("Persistence diff")
struct PersistenceDiffTests {
    @Test func firstSnapshotIsABaseline() {
        #expect(PersistenceDiff.events(previous: nil, current: [item("a")], nowMicros: now).isEmpty)
    }

    @Test func addedModifiedAndRemovedItemsBecomeEvents() {
        let prev = [item("keep"), item("change"), item("gone")]
        let cur = [item("keep"), item("change", sha: String(repeating: "b", count: 64)), item("new", sig: "unsigned", exe: "/tmp/x")]
        let ev = PersistenceDiff.events(previous: prev, current: cur, nowMicros: now)
        let summary = ev.map { "\($0["kind"]!.stringValue!):\($0["persistence"]!["label"]!.stringValue!):\($0["persistence"]!["change"]!.stringValue!)" }
        #expect(Set(summary) == ["persistence.add:change:modified", "persistence.add:new:created", "persistence.remove:gone:removed"])
        let new = ev.first { $0["persistence"]?["label"] == "new" }!
        #expect(new["persistence"]?["executable_signature_status"] == "unsigned" && new["persistence"]?["source"] == "snapshot")
    }
}

@Suite("Persistence monitor")
struct PersistenceMonitorTests {
    @Test func baselineThenAlertsOnANewUnsignedAgent() async throws {
        let (p, store) = try makePipeline()
        let snapshots = Box([item("zoom")])
        let monitor = PersistenceMonitor(store: store, pipeline: p, fetch: { snapshots.value })
        #expect(await monitor.poll(nowMicros: now) == 0)  // baseline
        snapshots.value = [item("zoom"), item("evil", sig: "unsigned", exe: "/Users/dev/Library/evil")]
        #expect(await monitor.poll(nowMicros: now + 60_000_000) == 1)
        let (alerts, _) = try store.listAlerts(status: nil, limit: 10, cursor: nil)
        #expect(alerts.map(\.ruleID) == ["PERS-001"])
        // Survives a restart: the stored snapshot is the new baseline, so nothing re-alerts.
        let restarted = PersistenceMonitor(store: store, pipeline: p, fetch: { snapshots.value })
        #expect(await restarted.poll(nowMicros: now + 120_000_000) == 0)
    }

    @Test func unavailableResponderChangesNothing() async throws {
        let (p, store) = try makePipeline()
        let monitor = PersistenceMonitor(store: store, pipeline: p, fetch: { nil })
        #expect(await monitor.poll(nowMicros: now) == 0)
        #expect(try store.setting(PersistenceMonitor.settingKey) == nil)
    }
}

final class Box<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var _v: T
    init(_ v: T) { _v = v }
    var value: T { get { lock.withLock { _v } } set { lock.withLock { _v = newValue } } }
}
