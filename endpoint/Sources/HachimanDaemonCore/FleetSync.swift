import Foundation
import HachimanDomain
import HachimanIPC
import HachimanStore

/// What the console is told about this Mac's monitoring. Everything here is
/// derived from the sensor's authenticated health snapshot and the daemon's own
/// counters; no file paths, user names or event content leave the device.
public enum FleetReporting {
    /// Local counters reported as-is (all non-negative totals).
    static let counterNames = [
        "events_lost", "events_decode_rejected", "ipc_batches_rejected", "self_events_suppressed",
        "enrichment_rejected", "enrichment_after_expiry", "enrichment_identity_conflict",
    ]

    /// `NOTIFY_BTM_LAUNCH_ITEM_ADD` -> `es.btm_launch_item_add`. Only `[a-z0-9_]`, so it
    /// always matches the server's key rule, whatever the sensor sent.
    static func subscriptionKey(_ name: String) -> String {
        var n = name.lowercased()
        if n.hasPrefix("notify_") { n.removeFirst(7) }
        let clean = String(n.unicodeScalars.filter { ("a"..."z").contains($0) || ("0"..."9").contains($0) || $0 == "_" }.map(Character.init))
        return "es." + String(clean.prefix(61))
    }

    static func snake(_ camel: String) -> String {
        var out = ""
        for ch in camel {
            if ch.isUppercase { out += "_" + ch.lowercased() } else { out.append(ch) }
        }
        return String(out.prefix(32))
    }

    public static func coverage(_ s: SensorHealthSnapshot?) -> [String: String] {
        var c: [String: String] = [:]
        guard let s else {
            c["sensor.extension"] = "unavailable"
            for sub in SensorHealthSnapshot.requiredSubscriptions { c[subscriptionKey(sub)] = "unavailable" }
            return c
        }
        c["sensor.extension"] = snake(s.extensionState.rawValue)
        c["sensor.es_client"] = snake(s.clientResult.rawValue)
        c["sensor.fda"] = switch s.fdaEvidence {
        case .unknown: "unknown"
        case .granted: "granted"
        case .denied: "denied"
        case .revoked: "revoked"
        }
        c["sensor.ipc"] = s.ipcConnected ? "active" : "off"
        c["sensor.session"] = s.sessionAlive ? "active" : "off"
        // Mandatory subscriptions first, so a missing one is never crowded out by extras.
        let extras = s.activeSubscriptions.subtracting(s.mandatorySubscriptions).sorted()
        for sub in s.mandatorySubscriptions.union(SensorHealthSnapshot.requiredSubscriptions).sorted() + extras where c.count < 64 {
            c[subscriptionKey(sub)] = s.activeSubscriptions.contains(sub) ? "active" : "off"
        }
        return c
    }

    public static func counters(_ s: SensorHealthSnapshot?, store: LocalStore) throws -> [String: Int64] {
        var c: [String: Int64] = [:]
        for name in counterNames { c[name] = Int64(max(0, try store.counter(name))) }
        c["outbox_pending"] = Int64(try store.outboxMessages(state: .pending).count + store.outboxMessages(state: .failed).count)
        if let s {
            // Ratios from the sensor are untrusted input: NaN is omitted, the rest clamped to [0, 1].
            if !s.eventLossRatio.isNaN { c["event_loss_ppm"] = Int64((min(max(s.eventLossRatio, 0), 1) * 1_000_000).rounded()) }
            if !s.hashCoverageRatio.isNaN { c["hash_coverage_pct"] = Int64((min(max(s.hashCoverageRatio, 0), 1) * 100).rounded()) }
        }
        return c
    }
}

/// Pure scheduling: heartbeat every 15 min ±10 %, immediately on a status change;
/// outbox every 60 s; failures back off exponentially (30 s … 1 h), never forever.
public struct FleetSchedule: Sendable {
    var nextHeartbeat: Int64
    var nextOutbox: Int64
    var nextCommandPoll: Int64
    var lastStatus: ProtectionLevel?
    var failures = 0
    var backoffUntil: Int64 = 0

    static func heartbeatDelay(random: Double) -> Int64 { 810 + Int64(min(max(random, 0), 1) * 180) }

    public init(nowSeconds: Int64, random: Double) {
        nextHeartbeat = nowSeconds
        nextOutbox = nowSeconds
        nextCommandPoll = nowSeconds
    }

    func commandsDue(nowSeconds: Int64) -> Bool { nowSeconds >= backoffUntil && nowSeconds >= nextCommandPoll }

    mutating func didPollCommands(nowSeconds: Int64) { nextCommandPoll = nowSeconds + 30 }

    func heartbeatDue(nowSeconds: Int64, status: ProtectionLevel) -> Bool {
        guard nowSeconds >= backoffUntil else { return false }
        return lastStatus != status || nowSeconds >= nextHeartbeat
    }

    func outboxDue(nowSeconds: Int64) -> Bool { nowSeconds >= backoffUntil && nowSeconds >= nextOutbox }

    mutating func didHeartbeat(nowSeconds: Int64, status: ProtectionLevel, random: Double) {
        lastStatus = status
        nextHeartbeat = nowSeconds + Self.heartbeatDelay(random: random)
        failures = 0
        backoffUntil = 0
    }

    mutating func didUpload(nowSeconds: Int64) { nextOutbox = nowSeconds + 60 }

    mutating func didFail(nowSeconds: Int64) {
        failures = min(failures + 1, 30)
        backoffUntil = nowSeconds + min(30 << (failures - 1), 3600)
    }
}

/// Drives FleetLink from the daemon. Never throws out: an unreachable or
/// rejecting console only delays the next attempt.
public actor FleetSync {
    let link: FleetLink
    let health: HealthMonitor
    let store: LocalStore
    var schedule: FleetSchedule?
    let executor: CommandExecutor?
    let policy: PolicyApplier?
    let posture: @Sendable () async -> [String: JSONValue]?

    public init(link: FleetLink, health: HealthMonitor, store: LocalStore, executor: CommandExecutor? = nil, policy: PolicyApplier? = nil,
                posture: @escaping @Sendable () async -> [String: JSONValue]? = { nil }) {
        self.posture = posture
        self.link = link
        self.health = health
        self.store = store
        self.executor = executor
        self.policy = policy
    }

    public func tick(nowSeconds: Int64) async {
        guard await link.status().enrolled, !(await link.status().paused) else { return }
        var s = schedule ?? FleetSchedule(nowSeconds: nowSeconds, random: Double.random(in: 0..<1))
        defer { schedule = s }
        let state = await health.current()
        if s.heartbeatDue(nowSeconds: nowSeconds, status: state.status) {
            let snap = await health.snapshotValue()
            // Policy is refreshed with every heartbeat; the applied version is reported.
            if let policy { await policy.refresh(nowMicros: nowSeconds * 1_000_000) }
            let applied = await policy?.current?.label
            do {
                let counters = (try? FleetReporting.counters(snap, store: store)) ?? [:]
                try await link.heartbeat(state: state, coverage: FleetReporting.coverage(snap), counters: counters, policyVersion: applied,
                                         posture: await posture())
                s.didHeartbeat(nowSeconds: nowSeconds, status: state.status, random: Double.random(in: 0..<1))
            } catch {
                s.didFail(nowSeconds: nowSeconds)
                return
            }
        }
        if let executor, s.commandsDue(nowSeconds: nowSeconds) {
            // Signed response actions: verified, run at most once, results reported.
            await executor.pollAndRun(nowMicros: nowSeconds * 1_000_000)
            s.didPollCommands(nowSeconds: nowSeconds)
        }
        if s.outboxDue(nowSeconds: nowSeconds) {
            do {
                _ = try await link.uploadOutbox(nowMicros: nowSeconds * 1_000_000)
                s.didUpload(nowSeconds: nowSeconds)
            } catch {
                s.didFail(nowSeconds: nowSeconds)
            }
        }
    }
}
