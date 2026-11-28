import Foundation
import HachimanDomain

/// Periodic self-integrity check. Each failure reason becomes an `agent.tamper`
/// event (TAMPER-001), deduplicated per reason by the rule's window.
public actor TamperMonitor {
    let pipeline: DetectionPipeline
    let check: @Sendable () -> [String]

    public init(pipeline: DetectionPipeline, check: @escaping @Sendable () -> [String]) {
        self.pipeline = pipeline
        self.check = check
    }

    @discardableResult
    public func poll(nowMicros: Int64) async -> Int {
        let failures = check()
        guard !failures.isEmpty else { return 0 }
        let events: [JSONValue] = failures.prefix(16).map {
            // Daily timestamp so a persistent failure isn't a brand-new event every 10 minutes.
            ["kind": "agent.tamper", "occurred_at": .string(UTCTimestamp.format(micros: nowMicros - nowMicros % 86_400_000_000)),
             "tamper": ["reason": .string(String($0.prefix(64)))]]
        }
        try? await pipeline.ingestLocal(events, source: "self_check", nowMicros: nowMicros)
        return events.count
    }
}
