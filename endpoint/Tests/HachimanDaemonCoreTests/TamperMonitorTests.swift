import Foundation
import Testing
import HachimanDomain
import HachimanStore
@testable import HachimanDaemonCore

@Suite("Tamper monitor")
struct TamperMonitorTests {
    @Test func integrityFailuresBecomeOneAlertPerReason() async throws {
        let (p, store) = try makePipeline()
        let failures = Box(["rules_modified", "signature_invalid:hachiman-responder"])
        let m = TamperMonitor(pipeline: p, check: { failures.value })
        #expect(await m.poll(nowMicros: now) == 2)
        #expect(await m.poll(nowMicros: now + 600_000_000) == 2)  // still failing: same alerts, deduplicated
        let (alerts, _) = try store.listAlerts(status: nil, limit: 10, cursor: nil)
        #expect(Set(alerts.map(\.ruleID)) == ["TAMPER-001"] && alerts.count == 2)
    }

    @Test func intactAgentRaisesNothing() async throws {
        let (p, store) = try makePipeline()
        #expect(await TamperMonitor(pipeline: p, check: { [] }).poll(nowMicros: now) == 0)
        #expect(try store.alertCount() == 0)
    }
}
