import Foundation
import Testing
import HachimanDomain
import HachimanIPC
import HachimanStore
import HachimanSync
@testable import HachimanDaemonCore

private func snapshot(active: Set<String> = SensorHealthSnapshot.requiredSubscriptions, fda: FDAEvidence = .granted(verifiedAtMicros: 1),
                      ext: SensorHealthSnapshot.ExtensionState = .activatedEnabled, loss: Double = 0.0025, hash: Double = 0.9) -> SensorHealthSnapshot {
    SensorHealthSnapshot(extensionState: ext, clientResult: .success, fdaEvidence: fda,
                         mandatorySubscriptions: SensorHealthSnapshot.requiredSubscriptions, activeSubscriptions: active,
                         sessionAlive: true, ipcConnected: true, lastHeartbeatMicros: 1, eventLossRatio: loss, hashCoverageRatio: hash)
}

private func validKey(_ k: String) -> Bool { k.wholeMatch(of: /[a-z0-9_.]{1,64}/) != nil }

@Suite("Fleet reporting: what the console is told about this Mac")
struct FleetReportingTests {
    @Test func coverageListsEverySubscriptionAndSensorState() {
        var active = SensorHealthSnapshot.requiredSubscriptions
        active.remove("NOTIFY_TCC_MODIFY")
        let c = FleetReporting.coverage(snapshot(active: active, fda: .denied(observedAtMicros: 5)))
        #expect(c["es.exec"] == "active" && c["es.btm_launch_item_add"] == "active")
        #expect(c["es.tcc_modify"] == "off")  // mandatory but not active: shown, never hidden
        #expect(c["sensor.extension"] == "activated_enabled")
        #expect(c["sensor.es_client"] == "success")
        #expect(c["sensor.fda"] == "denied")
        #expect(c["sensor.ipc"] == "active")
        for (k, v) in c { #expect(validKey(k) && v.utf8.count <= 32, "\(k)=\(v)") }
        #expect(c.count <= 64)
    }

    @Test func noSensorIsReportedAsUnavailableNotEmpty() {
        let c = FleetReporting.coverage(nil)
        #expect(c["sensor.extension"] == "unavailable")
        #expect(c["es.exec"] == "unavailable")
    }

    @Test func countersAreNonNegativeIntegersWithServerSafeKeys() throws {
        let store = try LocalStore.inMemory()
        try store.incrementCounter("events_lost", by: 7, nowMicros: 1)
        let c = try FleetReporting.counters(snapshot(loss: 0.0025, hash: 0.9), store: store)
        #expect(c["events_lost"] == 7)
        #expect(c["event_loss_ppm"] == 2500)
        #expect(c["hash_coverage_pct"] == 90)
        #expect(c["outbox_pending"] == 0)
        for (k, v) in c { #expect(validKey(k) && v >= 0) }
        // Garbage ratios from a misbehaving sensor are clamped, never negative or overflowing.
        let bad = try FleetReporting.counters(snapshot(loss: -3, hash: .infinity), store: store)
        #expect(bad["event_loss_ppm"] == 0 && bad["hash_coverage_pct"] == 100)
        let nan = try FleetReporting.counters(snapshot(loss: .nan, hash: .nan), store: store)
        #expect(nan["event_loss_ppm"] == nil && nan["hash_coverage_pct"] == nil)
    }
}

@Suite("Fleet sync loop: scheduling")
struct FleetSyncScheduleTests {
    @Test func heartbeatIntervalIsFifteenMinutesWithBoundedJitter() {
        for r in [0.0, 0.5, 0.999] {
            let d = FleetSchedule.heartbeatDelay(random: r)
            #expect(d >= 810 && d <= 990)
        }
    }

    @Test func dueLogic() {
        var s = FleetSchedule(nowSeconds: 0, random: 0.5)
        #expect(s.heartbeatDue(nowSeconds: 0, status: .protected))  // first tick reports immediately
        s.didHeartbeat(nowSeconds: 0, status: .protected, random: 0.5)
        #expect(!s.heartbeatDue(nowSeconds: 60, status: .protected))
        #expect(s.heartbeatDue(nowSeconds: 61, status: .degraded))  // a status change reports at once
        #expect(s.heartbeatDue(nowSeconds: 900, status: .protected))
        #expect(s.outboxDue(nowSeconds: 0))
        s.didUpload(nowSeconds: 0)
        #expect(!s.outboxDue(nowSeconds: 59) && s.outboxDue(nowSeconds: 60))
    }

    @Test func failuresBackOffButNeverStopForever() {
        var s = FleetSchedule(nowSeconds: 0, random: 0.5)
        s.didFail(nowSeconds: 0)
        #expect(!s.heartbeatDue(nowSeconds: 29, status: .protected))
        #expect(s.heartbeatDue(nowSeconds: 31, status: .protected))
        for _ in 0..<20 { s.didFail(nowSeconds: 0) }
        #expect(s.heartbeatDue(nowSeconds: 3601, status: .protected))  // capped at an hour
    }
}

@Suite("Fleet sync loop: one tick against a scripted console")
struct FleetSyncTickTests {
    @Test func unenrolledTickDoesNothing() async throws {
        let t = ScriptedTransport()
        let sync = FleetSync(link: try makeLink(t), health: HealthMonitor(), store: try LocalStore.inMemory())
        await sync.tick(nowSeconds: 0)
        #expect(t.requests.isEmpty)
    }

    @Test func enrolledTickSendsHeartbeatWithCoverageAndCounters() async throws {
        let t = ScriptedTransport()
        let store = try LocalStore.inMemory()
        let link = try makeLink(t, store: store)
        try await link.configure(baseURL: "https://hachiman.example.com")
        t.responses = [(201, #"{"device_id":"\#(deviceUUID)","credential":"\#(goodCredential)"}"#)]
        try await link.enrol(token: "hme_" + String(repeating: "a", count: 43))
        let health = HealthMonitor()
        await health.update(snapshot())
        let sync = FleetSync(link: link, health: health, store: store)
        t.responses = [(200, "{}"), (200, #"{"items":[]}"#)]
        await sync.tick(nowSeconds: 0)
        let hb = try #require(t.requests.first { $0.url.path == "/api/v1/device/heartbeat" })
        let body = try #require(hb.body.flatMap { try? StrictJSON.parse($0) })
        #expect(body["coverage"]?["es.exec"] == "active")
        #expect(body["counters"]?["event_loss_ppm"] == 2500)
        // A second tick a minute later doesn't heartbeat again (not due), and a failing
        // console doesn't throw out of the loop.
        await sync.tick(nowSeconds: 60)
        #expect(t.requests.filter { $0.url.path == "/api/v1/device/heartbeat" }.count == 1)
    }
}

@Suite("Fleet link transport reuse")
struct FleetTransportReuseTests {
    @Test func oneTransportPerHost() async throws {
        let t = ScriptedTransport()
        let made = Counter()
        let link = FleetLink(store: try LocalStore.inMemory(), credentials: FileCredentialStore(directory: tempServiceDir()),
                             transportFactory: { _ in made.bump(); return t }, agentVersion: "1", osVersion: "26")
        try await link.configure(baseURL: "https://hachiman.example.com")
        t.responses = [(201, #"{"device_id":"\#(deviceUUID)","credential":"\#(goodCredential)"}"#)]
        try await link.enrol(token: "hme_" + String(repeating: "a", count: 43))
        for _ in 0..<3 { _ = try? await link.uploadOutbox(nowMicros: 1) }
        #expect(made.value == 1)
    }
}

final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var n = 0
    func bump() { lock.withLock { n += 1 } }
    var value: Int { lock.withLock { n } }
}

@Suite("Fleet sync loop: command polling")
struct FleetCommandPollScheduleTests {
    @Test func commandsArePolledEveryThirtySeconds() {
        var s = FleetSchedule(nowSeconds: 0, random: 0.5)
        #expect(s.commandsDue(nowSeconds: 0))
        s.didPollCommands(nowSeconds: 0)
        #expect(!s.commandsDue(nowSeconds: 29) && s.commandsDue(nowSeconds: 30))
        s.didFail(nowSeconds: 30)
        #expect(!s.commandsDue(nowSeconds: 31))  // shares the failure backoff
    }
}

@Suite("Fleet sync: posture in heartbeats")
struct FleetPostureTests {
    @Test func heartbeatCarriesThePostureReport() async throws {
        let t = ScriptedTransport()
        let store = try LocalStore.inMemory()
        let link = try makeLink(t, store: store)
        try await link.configure(baseURL: "https://hachiman.example.com")
        t.responses = [(201, #"{"device_id":"\#(deviceUUID)","credential":"\#(goodCredential)"}"#)]
        try await link.enrol(token: "hme_" + String(repeating: "a", count: 43))
        var facts = PostureFacts()
        facts.fileVault = .off
        let posture = MacPosture.report(facts)
        let sync = FleetSync(link: link, health: HealthMonitor(), store: store, posture: { posture })
        t.responses = [(200, "{}")]
        await sync.tick(nowSeconds: 0)
        let hb = try #require(t.requests.first { $0.url.path == "/api/v1/device/heartbeat" })
        let body = try #require(hb.body.flatMap { try? StrictJSON.parse($0) })
        #expect(body["posture"]?["mac.filevault_off"] == "high" && body["posture"]?["posture.filevault"] == "off")
    }
}
