import Foundation
import Testing
import HachimanDomain
import HachimanResponse
import HachimanStore
@testable import HachimanDaemonCore

private func flow(_ host: String, verdict: String, pid: Int32 = 501) -> FlowRecord {
    FlowRecord(atMicros: now, pid: pid, app: "com.example.browser", remoteHost: host, remoteAddress: nil, remotePort: 443, proto: "tcp", verdict: verdict)
}

@Suite("Network monitor")
struct NetworkMonitorTests {
    @Test func blockedAttemptsAlertAndEverythingIsKeptForTheConsole() async throws {
        let (p, store) = try makePipeline()
        let batches = Box<[[FlowRecord]]>([[flow("apple.com", verdict: "allow"), flow("c2.example", verdict: "blocked_policy")],
                                           [flow("c2.example", verdict: "blocked_policy")]])
        let monitor = NetworkMonitor(pipeline: p, fetch: {
            var b = batches.value
            guard !b.isEmpty else { return [] }
            let first = b.removeFirst()
            batches.value = b
            return first
        })
        #expect(await monitor.poll(nowMicros: now) == 1)
        #expect(await monitor.poll(nowMicros: now + 30_000_000) == 1)
        let (alerts, _) = try store.listAlerts(status: nil, limit: 10, cursor: nil)
        #expect(alerts.map(\.ruleID) == ["NET-001"])  // deduplicated: same destination within the window
        let recent = await monitor.recent()
        #expect(recent.count == 3 && recent.first?.remoteHost == "c2.example")  // newest first
        let out = await monitor.report()
        #expect(out["connections"]?.arrayValue?.count == 3)
    }

    @Test func recentWindowIsBounded() async throws {
        let (p, _) = try makePipeline()
        let monitor = NetworkMonitor(pipeline: p, capacity: 5, fetch: { (0..<9).map { flow("h\($0).example", verdict: "allow") } })
        await monitor.poll(nowMicros: now)
        #expect(await monitor.recent().count == 5)
    }

    @Test func isolationDropsDoNotAlert() async throws {
        let (p, store) = try makePipeline()
        let monitor = NetworkMonitor(pipeline: p, fetch: { [flow("apple.com", verdict: "blocked_isolation")] })
        await monitor.poll(nowMicros: now)
        #expect(try store.alertCount() == 0)
    }
}


@Suite("Network monitor availability")
struct NetworkMonitorAvailabilityTests {
    @Test func reportsOnlyWhenTheFilterAnswered() async throws {
        let (p, _) = try makePipeline()
        let down = NetworkMonitor(pipeline: p, fetch: { nil })
        await down.poll(nowMicros: now)
        let none = await down.reportIfReachable()
        #expect(none.map { _ in true } == Optional<Bool>.none)  // (JSONValue is nil-literal-expressible: compare the Optional itself)
        let up = NetworkMonitor(pipeline: p, fetch: { [] })
        await up.poll(nowMicros: now)
        let some = await up.reportIfReachable()
        #expect(some.map { _ in true } == true)
    }
}
