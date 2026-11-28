import Foundation
import HachimanDomain
import HachimanIPC

/// Deterministic replay of synthetic sensor events, for tests and diagnostics
/// only (REQ-EPT-002). It is never linked into the system extension or daemon
/// release targets, and the daemon rejects `source: replay` in production
/// mode. Synthetic fixtures cannot satisfy real-sensor release gates.
public struct ReplayAdapter: Sendable {
    public let session: String
    public let bootID: String
    public let events: [JSONValue]
    public init(session: String = "6f1c102b-0000-4000-8000-00000000beef", bootID: String = "boot-replay", events: [JSONValue]) {
        self.session = session
        self.bootID = bootID
        self.events = events
    }

    public func batches(maxBatch: Int = 64) -> [EventBatch] {
        var s = BatchSender(session: session, bootID: bootID, capacity: max(1, events.count), maxBatch: maxBatch, maxInFlight: Int.max)
        for e in events { s.enqueue(e) }
        var out: [EventBatch] = []
        while let b = s.nextBatch() { out.append(b) }
        return out
    }
}
