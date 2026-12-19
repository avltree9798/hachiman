import EndpointSecurity
import Foundation
import HachimanDomain
import HachimanIPC
import HachimanNormalizer
import HachimanSensor

// Hachiman Sensor: a first-party EndpointSecurity system extension (REQ-EPT-002).
// It runs as root with the ES client entitlement and needs Full Disk Access.
// It projects events, performs the fixed exec-only hashing, and sends bounded
// batches to the daemon. It exposes no service and accepts no commands: response
// actions are performed by the separate root helper, hachiman-responder.

final class SensorState: @unchecked Sendable {
    let lock = NSLock()
    var sender: BatchSender
    init(session: String, bootID: String) { sender = BatchSender(session: session, bootID: bootID, capacity: 20_000, maxBatch: 256, maxInFlight: 4) }
    var drops = KernelSequenceTracker.Drops(typeDropped: 0, globalDropped: 0)
    var lastEventMicros: Int64 = 0
    var fdaEvidence: FDAEvidence = .unknown
    var lastFDAProbe = Date.distantPast
}

/// Daemon link: the code-signing requirement pins the daemon's identity, and
/// replies are bounded and strictly parsed.
final class DaemonLink: @unchecked Sendable {
    let conn: NSXPCConnection
    init(_ config: XPCClientConfiguration) {
        conn = config.makeConnection()  // .privileged lookup + pinned daemon signature
        conn.resume()
    }
    func send(_ data: Data, reply: @escaping @Sendable (Data?) -> Void) {
        guard let p = conn.remoteObjectProxyWithErrorHandler({ _ in reply(nil) }) as? HachimanDaemonXPC else { return reply(nil) }
        p.request(data) { reply($0) }
    }
}

/// Everything runs off the main thread (ES delivery, dispatch timers, XPC replies). Top-level
/// code in main.swift is main-actor isolated under Swift 6, and closures created there inherit
/// that isolation, so the runtime trapped ("Block was expected to execute on queue
/// com.apple.main-thread") the first time a timer fired. Setting up inside a nonisolated
/// function keeps every closure nonisolated.
nonisolated func runSensor() -> Never {
    let session = UUID().uuidString.lowercased()
    let bootID: String = {
        var tv = timeval()
        var size = MemoryLayout<timeval>.size
        sysctlbyname("kern.boottime", &tv, &size, nil, 0)
        return "boot-\(tv.tv_sec)"
    }()
    let state = SensorState(session: session, bootID: bootID)

    // Fail closed: never talk to a daemon whose signing identity we cannot pin.
    guard let daemonXPC = XPCClientConfiguration.forMainBundle(service: XPCServices.sensor) else {
        FileHandle.standardError.write(Data("hachiman-sensor: missing or invalid HachimanTeamID; refusing to start\n".utf8))
        exit(78)
    }
    let link = DaemonLink(daemonXPC)

    let hashWorker = HashWorker { originalEventID, outcome in
        // Joined to the original exec by stable event ID; no file content ever crosses IPC (REQ-EPT-014).
        guard case let .verified(digest, _) = outcome else { return }
        let msg: JSONValue = ["type": "hash_enrichment", "original_event_id": .string(originalEventID), "sha256": .string(digest.hex)]
        link.send(msg.canonicalData()) { _ in }
    }

    let enqueue: @Sendable (JSONValue, HashRequest?) -> Void = { event, hash in
        let ordinal: UInt64? = state.lock.withLock {
            state.lastEventMicros = UTCTimestamp.micros(Date())
            return state.sender.enqueue(event)
        }
        if let hash, let ordinal {
            hashWorker.submit(hash, originalEventID: EventIDs.derive(bootID: bootID, session: session, ordinal: ordinal))
        }
    }
    let countDrops: @Sendable (KernelSequenceTracker.Drops) -> Void = { d in
        state.lock.withLock { state.drops.typeDropped += d.typeDropped; state.drops.globalDropped += d.globalDropped }
    }
    let client = NativeESClient(onEvent: enqueue, onDrops: countDrops)

    let startResult = client.start()
    // Credential-store opens (CRED-010..013) on their own client; optional, so a failure here
    // shows as the subscription being off rather than the sensor being unprotected.
    let credentials = CredentialAccessClient(onEvent: { enqueue($0, nil) }, onDrops: countDrops)
    if startResult == .success { credentials.start(targets: CredentialPaths.all()) }
    state.fdaEvidence = startResult == .success ? .granted(verifiedAtMicros: UTCTimestamp.micros(Date())) : (startResult == .errNotPermitted ? .denied(observedAtMicros: UTCTimestamp.micros(Date())) : .unknown)

    /// Periodic FDA verification with a fresh, short-lived ES client. NOT_PERMITTED
    /// means revoked. Runs at most every 240 s to stay inside the 300 s freshness
    /// bound (SEC-FDA-004a). It is bounded and never loops; M0 validates the cadence.
    func verifyFDA() {
        var probe: OpaquePointer?
        let r = es_new_client(&probe) { _, _ in }
        let now = UTCTimestamp.micros(Date())
        switch r {
        case ES_NEW_CLIENT_RESULT_SUCCESS: state.lock.withLock { state.fdaEvidence = .granted(verifiedAtMicros: now) }
        case ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED: state.lock.withLock { state.fdaEvidence = .revoked(observedAtMicros: now) }
        default: state.lock.withLock { state.fdaEvidence = .unknown }
        }
        if let probe { es_delete_client(probe) }
    }

    let flushTimer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
    flushTimer.schedule(deadline: .now() + 1, repeating: .milliseconds(500))
    flushTimer.setEventHandler {
        for b in state.lock.withLock({ state.sender.retryUnacknowledged() }) + [state.lock.withLock({ state.sender.nextBatch() })].compactMap({ $0 }) {
            link.send(b.encode()) { reply in
                // Acknowledged only after the daemon's durable commit (REQ-EPT-007).
                if let reply, let ack = try? BatchAck.decode(reply), ack.session == session {
                    state.lock.withLock { state.sender.acknowledge(lastOrdinal: ack.lastOrdinal) }
                }
            }
        }
    }
    flushTimer.resume()

    let healthTimer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
    healthTimer.schedule(deadline: .now() + 2, repeating: .seconds(15))
    healthTimer.setEventHandler {
        let due = state.lock.withLock { () -> Bool in
            guard Date().timeIntervalSince(state.lastFDAProbe) >= 240 else { return false }
            state.lastFDAProbe = Date()
            return true
        }
        if due {
            verifyFDA()
            credentials.watch(CredentialPaths.all())  // new browser profiles or users, every 4 minutes
        }
        let (fda, dropped, queued) = state.lock.withLock { (state.fdaEvidence, state.sender.stats.overflowDropped, state.sender.queueDepth) }
        let snapshot = SensorHealthSnapshot(
            extensionState: .activatedEnabled, clientResult: client.lastResult, fdaEvidence: fda,
            mandatorySubscriptions: SensorHealthSnapshot.requiredSubscriptions, activeSubscriptions: client.activeSubscriptions.union(credentials.activeSubscriptions),
            sessionAlive: client.lastResult == .success, ipcConnected: true, lastHeartbeatMicros: UTCTimestamp.micros(Date()),
            eventLossRatio: queued > 0 ? Double(dropped) / Double(max(1, queued + dropped)) : 0, hashCoverageRatio: 1)
        guard let snapJSON = try? JSONEncoder().encode(snapshot), let snapValue = try? StrictJSON.parse(snapJSON) else { return }
        link.send(JSONValue.object(["type": "health", "snapshot": snapValue]).canonicalData()) { _ in }
    }
    healthTimer.resume()

    dispatchMain()
}

runSensor()
