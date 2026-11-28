import Foundation
import Testing
import HachimanDomain
@testable import HachimanIPC

let session = "6f1c102b-0000-4000-8000-000000000001"

func batch(_ first: UInt64, _ last: UInt64, session s: String = session) -> EventBatch {
    EventBatch(session: s, bootID: "boot-1", firstOrdinal: first, lastOrdinal: last, events: (first...last).map { ["ordinal": .int(Int64($0))] })
}

@Suite("Sensor IPC batches")
struct BatchTests {
    @Test func roundTripAndStrictDecoding() throws {
        let b = batch(1, 3)
        let decoded = try EventBatch.decode(b.encode())
        #expect(decoded == b)
    }

    @Test(arguments: [
        #"{"v":2,"type":"event_batch","session":"6f1c102b-0000-4000-8000-000000000001","boot_id":"b","first":1,"last":1,"events":[{}]}"#,
        #"{"v":1,"type":"shell","session":"6f1c102b-0000-4000-8000-000000000001","boot_id":"b","first":1,"last":1,"events":[{}]}"#,
        #"{"v":1,"type":"event_batch","session":"not-a-uuid","boot_id":"b","first":1,"last":1,"events":[{}]}"#,
        #"{"v":1,"type":"event_batch","session":"6f1c102b-0000-4000-8000-000000000001","boot_id":"b","first":2,"last":1,"events":[]}"#,
        #"{"v":1,"type":"event_batch","session":"6f1c102b-0000-4000-8000-000000000001","boot_id":"b","first":1,"last":2,"events":[{}]}"#,
        #"{"v":1,"type":"event_batch","session":"6f1c102b-0000-4000-8000-000000000001","boot_id":"b","first":0,"last":0,"events":[{}]}"#,
        #"{"v":1,"type":"event_batch","session":"6f1c102b-0000-4000-8000-000000000001","boot_id":"b","first":1,"last":1,"events":[{}],"x":1}"#,
    ])
    func rejectsInvalidBatches(_ text: String) {
        #expect(throws: IPCError.self) { try EventBatch.decode(Data(text.utf8)) }
    }

    @Test func rejectsOversizedBatch() {
        let big = EventBatch(session: session, bootID: "b", firstOrdinal: 1, lastOrdinal: 1, events: [["blob": .string(String(repeating: "x", count: 300_000))]])
        #expect(throws: IPCError.self) { try EventBatch.decode(big.encode()) }
        let many = EventBatch(session: session, bootID: "b", firstOrdinal: 1, lastOrdinal: 513, events: Array(repeating: [:], count: 513))
        #expect(throws: IPCError.self) { try EventBatch.decode(many.encode()) }
    }
}

@Suite("Daemon batch receiver: ack-after-commit, gaps, duplicates")
struct ReceiverTests {
    @Test func acceptsContiguousAndReacksDuplicatesWithoutReprocessing() {
        var r = BatchReceiver()
        #expect(r.classify(batch(1, 3)) == .process(gapBefore: 0))
        r.committed(batch(1, 3))
        #expect(r.classify(batch(1, 3)) == .duplicate)  // retry after lost ack
        #expect(r.classify(batch(4, 5)) == .process(gapBefore: 0))
    }

    @Test func recordsGapsAndOverlapsExplicitly() {
        var r = BatchReceiver()
        r.committed(batch(1, 3))
        #expect(r.classify(batch(10, 12)) == .process(gapBefore: 6))
        r.committed(batch(10, 12))
        #expect(r.stats.gapEvents == 6)
        #expect(r.classify(batch(11, 14)) == .reject(.overlap))
    }

    @Test func newSessionResetsBaselineAndRecordsDisconnect() {
        var r = BatchReceiver()
        r.committed(batch(1, 3))
        let other = "6f1c102b-0000-4000-8000-000000000002"
        #expect(r.classify(batch(1, 1, session: other)) == .process(gapBefore: 0))
        r.committed(batch(1, 1, session: other))
        #expect(r.stats.sessionChanges == 1)
        #expect(r.currentSession == other)
    }

    @Test func firstBatchOfSessionNotStartingAtOneIsAGap() {
        let r = BatchReceiver()
        #expect(r.classify(batch(5, 6)) == .process(gapBefore: 4))
    }
}

@Suite("Sensor-side bounded sender")
struct SenderTests {
    @Test func boundedQueueCountsOverflowAsLoss() {
        var s = BatchSender(session: session, bootID: "b", capacity: 3, maxBatch: 2, maxInFlight: 1)
        for i in 0..<5 { s.enqueue(["i": .int(Int64(i))]) }
        #expect(s.stats.overflowDropped == 2)
        let b1 = s.nextBatch()!
        #expect(b1.firstOrdinal == 1 && b1.lastOrdinal == 2)
        #expect(s.nextBatch() == nil)  // in-flight limit
        s.acknowledge(lastOrdinal: 2)
        let b2 = s.nextBatch()!
        #expect(b2.firstOrdinal == 3)
    }

    @Test func overflowGapIsVisibleAsOrdinalJump() {
        var s = BatchSender(session: session, bootID: "b", capacity: 1, maxBatch: 10, maxInFlight: 1)
        s.enqueue(["a": 1])
        s.enqueue(["b": 2])  // dropped, but still consumes an ordinal so the daemon sees a gap
        s.enqueue(["c": 3])  // dropped
        let b = s.nextBatch()!
        #expect(b.events.count == 1 && b.firstOrdinal == 1)
        s.acknowledge(lastOrdinal: 1)
        s.enqueue(["d": 4])
        let next = s.nextBatch()!
        #expect(next.firstOrdinal == 4)  // ordinals 2-3 lost → receiver records a 2-event gap
    }

    @Test func unackedBatchIsRetriedWithSameOrdinals() {
        var s = BatchSender(session: session, bootID: "b", capacity: 10, maxBatch: 5, maxInFlight: 1)
        s.enqueue(["a": 1])
        let b = s.nextBatch()!
        let retry = s.retryUnacknowledged()
        #expect(retry == [b])
    }
}

@Suite("ES kernel sequence tracking (REQ-EPT-008)")
struct SequenceTrackerTests {
    @Test func detectsPerTypeAndGlobalDrops() {
        var t = KernelSequenceTracker()
        #expect(t.observe(eventType: 9, seq: 0, globalSeq: 0) == .init(typeDropped: 0, globalDropped: 0))
        #expect(t.observe(eventType: 9, seq: 1, globalSeq: 1) == .init(typeDropped: 0, globalDropped: 0))
        #expect(t.observe(eventType: 9, seq: 4, globalSeq: 2) == .init(typeDropped: 2, globalDropped: 0))
        #expect(t.observe(eventType: 3, seq: 0, globalSeq: 7) == .init(typeDropped: 0, globalDropped: 4))
        t.resetForNewClient()
        #expect(t.observe(eventType: 9, seq: 0, globalSeq: 0) == .init(typeDropped: 0, globalDropped: 0))
        #expect(t.totals.typeDropped == 2 && t.totals.globalDropped == 4)
    }
}

@Suite("UI XPC protocol and peer requirements")
struct UIProtocolTests {
    @Test func allowlistedRequestsOnly() throws {
        let ok = try UIRequest.decode(Data(#"{"v":1,"method":"status"}"#.utf8))
        #expect(ok == .status)
        let page = try UIRequest.decode(Data(#"{"v":1,"method":"list_alerts","status":"open","limit":20}"#.utf8))
        #expect(page == .listAlerts(status: .open, limit: 20, cursor: nil))
        for bad in [
            #"{"v":1,"method":"exec","command":"rm -rf /"}"#,
            #"{"v":1,"method":"read_file","path":"/etc/master.passwd"}"#,
            #"{"v":1,"method":"hash","path":"/Users/x/secret"}"#,
            #"{"v":2,"method":"status"}"#,
            #"{"v":1,"method":"list_alerts","limit":1000}"#,
            #"{"v":1,"method":"list_alerts","status":"deleted"}"#,
            #"{"v":1,"method":"status","extra":true}"#,
            #"{"v":1,"method":"set_alert_status","alert_id":"../../x","status":"resolved"}"#,
        ] {
            #expect(throws: IPCError.self, "\(bad)") { try UIRequest.decode(Data(bad.utf8)) }
        }
    }

    @Test func mutatingRequestsRequireAuthorisedUser() {
        #expect(UIRequest.status.isReadOnly)
        #expect(!UIRequest.setAlertStatus(alertID: "6f1c102b-0000-4000-8000-000000000001", status: .resolved, reason: nil).isReadOnly)
        #expect(!UIRequest.deleteLocalData.isReadOnly)
    }

    @Test func codeRequirementIsInjectionSafe() throws {
        let r = try PeerRequirement(teamID: "ABCDE12345", identifier: "com.hachiman.daemon").requirementString
        #expect(r == #"anchor apple generic and identifier "com.hachiman.daemon" and certificate leaf[subject.OU] = "ABCDE12345""#)
        #expect(throws: IPCError.self) { try PeerRequirement(teamID: "ABCDE12345\" or true", identifier: "x") }
        #expect(throws: IPCError.self) { try PeerRequirement(teamID: "ABCDE12345", identifier: "x\" or anchor") }
        #expect(throws: IPCError.self) { try PeerRequirement(teamID: "short", identifier: "com.x") }
    }
}

@Suite("Fleet UI requests")
struct FleetUIRequestTests {
    let token = "hme_" + String(repeating: "a", count: 43)

    @Test func decodesFleetRequestsWithCorrectPrivilege() throws {
        #expect(try UIRequest.decode(Data(#"{"v":1,"method":"fleet_status"}"#.utf8)) == .fleetStatus)
        let cfg = try UIRequest.decode(Data(#"{"v":1,"method":"fleet_configure","base_url":"https://hachiman.example.com"}"#.utf8))
        #expect(cfg == .fleetConfigure(baseURL: "https://hachiman.example.com") && !cfg.isReadOnly)
        let enrol = try UIRequest.decode(Data(#"{"v":1,"method":"fleet_enrol","token":"\#(token)"}"#.utf8))
        #expect(!enrol.isReadOnly && UIRequest.fleetStatus.isReadOnly && !UIRequest.fleetUnenrol.isReadOnly)
        // Re-pinning changes trust: admin-only, and takes no parameters (no key can be supplied locally or remotely).
        #expect(try UIRequest.decode(Data(#"{"v":1,"method":"fleet_repin"}"#.utf8)) == .fleetRepin && !UIRequest.fleetRepin.isReadOnly)
        #expect(throws: (any Error).self) { try UIRequest.decode(Data(#"{"v":1,"method":"fleet_repin","public_key":"x"}"#.utf8)) }
        // The token is never echoed in descriptions or logs.
        #expect(!String(describing: enrol).contains(token))
    }

    @Test(arguments: [
        #"{"v":1,"method":"fleet_enrol","token":"short"}"#,
        #"{"v":1,"method":"fleet_enrol"}"#,
        #"{"v":1,"method":"fleet_configure","base_url":"http://x.example"}"#,
        #"{"v":1,"method":"fleet_configure","base_url":42}"#,
        #"{"v":1,"method":"fleet_status","extra":1}"#,
    ])
    func rejectsMalformedFleetRequests(_ text: String) {
        #expect(throws: IPCError.self) { try UIRequest.decode(Data(text.utf8)) }
    }
}
