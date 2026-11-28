import Foundation
import GRDB
import Testing
import HachimanCrypto
import HachimanDomain
@testable import HachimanStore

let day0: Int64 = 1_795_737_600_000_000  // 2026-11-27T00:00:00Z
let SHA = "sha256:" + String(repeating: "ab", count: 32)
let CDH = "cdhash:" + String(repeating: "cd", count: 20)
let SHA2 = "sha256:" + String(repeating: "ef", count: 32)

func makeStore() throws -> LocalStore { try LocalStore.inMemory() }

func match(_ exec: String, at micros: Int64, iocs: [String], window: Int = 3600, rule: String = "EXEC-003") -> MatchRecord {
    MatchRecord(
        ruleID: rule, ruleVersion: 1, severity: .high, confidence: .high, summary: "Executable matches a curated malicious code identity",
        deviceID: "dev-1", originalEventID: exec, occurredAtMicros: micros, dedupWindowSeconds: window, identities: iocs,
        evidence: [EvidenceSnapshot(eventID: exec, json: #"{"exec_event_id":"\#(exec)"}"#)], coverage: nil)
}

@Suite("Alert occurrence semantics (DET-EXEC-001/002)")
struct AlertStoreTests {
    @Test func oneExecutionCountsOnceAcrossReplayAndLateEnrichment() throws {
        let store = try makeStore()
        let r1 = try store.recordMatch(match("e1", at: day0 + 10_000_000, iocs: [CDH]))
        #expect(r1.outcome == .created)
        // Replay of the same event and late SHA-256 for the same exec.
        let r2 = try store.recordMatch(match("e1", at: day0 + 10_000_000, iocs: [CDH]))
        let r3 = try store.recordMatch(match("e1", at: day0 + 10_000_000, iocs: [SHA]))
        #expect(r2.outcome == .duplicateExecution && r3.outcome == .duplicateExecution)
        #expect(r2.alertID == r1.alertID && r3.alertID == r1.alertID)
        let a = try store.alert(r1.alertID)!
        #expect(a.occurrenceCount == 1)
        // The late SHA-256 became an alias of the same alert in the same bucket.
        #expect(try store.aliases(alertID: r1.alertID).sorted() == [CDH, SHA].sorted())
    }

    @Test func repeatExecutionsAggregatePerIOCAndBucket() throws {
        let store = try makeStore()
        let a = try store.recordMatch(match("e1", at: day0 + 60_000_000, iocs: [SHA]))
        let b = try store.recordMatch(match("e2", at: day0 + 120_000_000, iocs: [SHA]))
        #expect(b.outcome == .aggregated && b.alertID == a.alertID)
        #expect(try store.alert(a.alertID)!.occurrenceCount == 2)
        // Next UTC hour bucket → a new alert (fixed boundaries, never rolling).
        let c = try store.recordMatch(match("e3", at: day0 + 3_600_000_000, iocs: [SHA]))
        #expect(c.outcome == .created && c.alertID != a.alertID)
        // Bucket boundary is on original exec time, inclusive start.
        let d = try store.recordMatch(match("e4", at: day0 + 3_599_999_999, iocs: [SHA]))
        #expect(d.alertID == a.alertID)
    }

    @Test func aliasJoinsLaterExecutionsByAnyKnownIdentity() throws {
        let store = try makeStore()
        let a = try store.recordMatch(match("e1", at: day0, iocs: [CDH, SHA]))
        // A later exec observed only by SHA-256 joins via alias.
        let b = try store.recordMatch(match("e2", at: day0 + 5_000_000, iocs: [SHA]))
        #expect(b.alertID == a.alertID)
        let alert = try store.alert(a.alertID)!
        #expect(alert.fingerprint.contains(CDH))  // CDHash preferred as primary identity
    }

    @Test func splitAliasesAttachToExactlyOneDeterministicAlert() throws {
        let store = try makeStore()
        let a = try store.recordMatch(match("e1", at: day0, iocs: [CDH]))
        let b = try store.recordMatch(match("e2", at: day0 + 1_000_000, iocs: [SHA]))
        #expect(a.alertID != b.alertID)  // residual split risk, by design
        let c = try store.recordMatch(match("e3", at: day0 + 2_000_000, iocs: [CDH, SHA]))
        #expect(c.alertID == a.alertID)  // earliest created wins
        #expect(try store.alert(a.alertID)!.occurrenceCount == 2)
        #expect(try store.alert(b.alertID)!.occurrenceCount == 1)  // never counted twice
        #expect(try store.relatedAlerts(a.alertID).contains(b.alertID))
    }

    @Test func neverInfersEquivalenceFromPathOrName() throws {
        let store = try makeStore()
        let a = try store.recordMatch(match("e1", at: day0, iocs: [SHA]))
        let b = try store.recordMatch(match("e2", at: day0 + 1, iocs: [SHA2]))
        #expect(a.alertID != b.alertID)
    }

    @Test func onceAMinuteFor24HoursYields1440OccurrencesInAtMost24Alerts() throws {
        let store = try makeStore()
        var alerts = Set<String>()
        for i in 0..<1440 {
            let r = try store.recordMatch(match("exec-\(i)", at: day0 + Int64(i) * 60_000_000, iocs: [SHA]))
            alerts.insert(r.alertID)
        }
        #expect(alerts.count == 24)
        let total = try alerts.reduce(0) { $0 + (try store.alert($1)!.occurrenceCount) }
        #expect(total == 1440)
        // Replaying all 1440 executions changes nothing.
        for i in 0..<1440 { _ = try store.recordMatch(match("exec-\(i)", at: day0 + Int64(i) * 60_000_000, iocs: [SHA])) }
        #expect(try alerts.reduce(0) { $0 + (try store.alert($1)!.occurrenceCount) } == 1440)
    }

    @Test func outboxCoalescesPendingRevisionsWithCumulativeCount() throws {
        let store = try makeStore()
        let a = try store.recordMatch(match("e1", at: day0, iocs: [SHA]))
        _ = try store.recordMatch(match("e2", at: day0 + 1, iocs: [SHA]))
        _ = try store.recordMatch(match("e3", at: day0 + 2, iocs: [SHA]))
        let pending = try store.outboxMessages(state: .pending)
        #expect(pending.count == 1)  // coalesced, never one message per occurrence
        let snap = try StrictJSON.parse(Data(pending[0].payload.utf8))
        #expect(snap["count"] == .int(3) && snap["source_revision"] == .int(3) && snap["alert_id"] == .string(a.alertID))
        // Once a message is in flight it is immutable; newer revisions queue separately.
        let claimed = try store.claimOutbox(limit: 8, nowMicros: UTCTimestamp.micros(Date()))
        #expect(claimed.count == 1)
        _ = try store.recordMatch(match("e4", at: day0 + 3, iocs: [SHA]))
        let after = try store.outboxMessages(state: .inflight)
        #expect(after.count == 1 && after[0].payload == claimed[0].payload)
        let newPending = try store.outboxMessages(state: .pending)
        #expect(newPending.count == 1)
        #expect(try StrictJSON.parse(Data(newPending[0].payload.utf8))["source_revision"] == .int(4))
    }

    @Test func payloadDigestMatchesCloudCanonicalDigest() throws {
        let store = try makeStore()
        _ = try store.recordMatch(match("e1", at: day0, iocs: [SHA]))
        let m = try store.outboxMessages(state: .pending)[0]
        let alertJSON = try StrictJSON.parse(Data(m.payload.utf8))
        #expect(m.payloadDigest == Digests.sha256Hex(alertJSON.canonicalData()))
    }

    @Test func statusTransitionsAreValidatedLocally() throws {
        let store = try makeStore()
        let a = try store.recordMatch(match("e1", at: day0, iocs: [SHA]))
        try store.setStatus(a.alertID, to: .acknowledged, reason: nil)
        #expect(throws: StoreError.self) { try store.setStatus(a.alertID, to: .acknowledged, reason: nil) }
        try store.setStatus(a.alertID, to: .resolved, reason: "done")
        #expect(throws: StoreError.self) { try store.setStatus(a.alertID, to: .open, reason: nil) }  // reopen needs reason
        try store.setStatus(a.alertID, to: .open, reason: "recurred")
    }
}
