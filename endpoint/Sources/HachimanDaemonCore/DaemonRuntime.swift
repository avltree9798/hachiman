import Darwin
import Foundation
import HachimanDomain
import HachimanIPC
import HachimanStore

public enum SensorCapabilities {
    /// Capabilities the native sensor reports when its subscriptions are active.
    /// The live set comes from the sensor's health snapshot; rules needing an
    /// unavailable capability evaluate to unknown (REQ-DET-004).
    public static let macOSBaseline: Set<String> = [
        "process.exec", "process.fork", "process.exit", "process.ancestry", "process.hash_enrichment", "process.args", "persistence.btm",
        "security.xprotect", "security.gatekeeper", "security.tcc", "file.create", "file.write", "file.open", "file.rename", "file.unlink", "network.flow", "health",
    ]
}

public struct DaemonConfiguration: Sendable {
    public var dataDirectory = "/Library/Application Support/Hachiman/daemon"
    public var ruleBundlePath = "/Library/Application Support/Hachiman/rules/endpoint-rules.json"
    public var deviceID = "unenrolled"
    public var authorisedReaderUIDs: Set<uid_t> = []
    public var uiRequirement = ""
    public var sensorRequirement = ""

    /// The team ID is baked in at build time (Info.plist key HachimanTeamID).
    /// It is never read from the environment or arguments (REQ-EPT-032).
    public static func load() -> DaemonConfiguration {
        var c = DaemonConfiguration()
        // Fail closed: without a build-time Team ID the requirements stay empty and
        // DaemonXPCService rejects every connection.
        guard let team = Bundle.main.object(forInfoDictionaryKey: "HachimanTeamID") as? String, !team.isEmpty else { return c }
        if let ui = try? PeerRequirement(teamID: team, identifier: HachimanIdentity.app),
            let cli = try? PeerRequirement(teamID: team, identifier: HachimanIdentity.ctl)
        {
            c.uiRequirement = "(\(ui.requirementString)) or (\(cli.requirementString))"
        }
        if let s = try? PeerRequirement(teamID: team, identifier: HachimanIdentity.sensor) { c.sensorRequirement = s.requirementString }
        return c
    }
}

public enum UserAuthorisation {
    /// Membership of the local `admin` group (gid 80), checked against the
    /// XPC-authenticated effective UID, never a UI-supplied identifier.
    public static func isAdmin(uid: uid_t) -> Bool {
        guard let pw = getpwuid(uid) else { return false }
        var groups = [gid_t](repeating: 0, count: 64)
        var n: Int32 = 64
        let ok = groups.withUnsafeMutableBufferPointer { buf in
            buf.baseAddress!.withMemoryRebound(to: Int32.self, capacity: 64) { getgrouplist(pw.pointee.pw_name, Int32(pw.pointee.pw_gid), $0, &n) }
        }
        return ok != -1 && groups.prefix(Int(n)).contains(80)
    }

    public static func isAuthorisedReader(uid: uid_t, extra: Set<uid_t>) -> Bool { isAdmin(uid: uid) || extra.contains(uid) }
}

/// Holds the latest sensor health snapshot and evaluates protection status.
public actor HealthMonitor {
    var snapshot: SensorHealthSnapshot?
    var tracker = HealthEpisodeTracker()
    let policy = ProtectionPolicy()

    public init() {}

    public func update(_ s: SensorHealthSnapshot) { snapshot = s }

    public func snapshotValue() -> SensorHealthSnapshot? { snapshot }

    public func current() -> ProtectionState { policy.evaluate(snapshot, nowMicros: UTCTimestamp.micros(Date())) }

    public func tick(store: LocalStore) {
        let now = UTCTimestamp.micros(Date())
        let state = policy.evaluate(snapshot, nowMicros: now)
        for ev in tracker.observe(state, nowMicros: now) {
            let payload: JSONValue = [
                "kind": "health.status", "rule_id": .string(ev.ruleID), "severity": .string(ev.severity.rawValue),
                "health": ["status": .string(ev.status.rawValue), "reason": .string(ev.reasons.map(\.rawValue).joined(separator: ","))],
                "episode": .string(ev.kind.rawValue), "disclosure": .string(ev.disclosure),
            ]
            let id = "health-\(ev.kind.rawValue)-\(ev.atMicros)"
            _ = try? store.insertEvent(id: id, occurredAt: ev.atMicros, observedAt: now, kind: "health.status", processInstanceID: nil, payload: payload, priority: 1)
        }
    }
}

/// Routes authenticated sensor messages: event batches, hash enrichment and health.
public enum SensorMessageRouter {
    public static func route(_ data: Data, pipeline: DetectionPipeline, health: HealthMonitor) async -> Data {
        guard data.count <= XPCServices.maxPayload, let type = (try? StrictJSON.parse(data, maxBytes: XPCServices.maxPayload))?["type"]?.stringValue else {
            return XPCServices.errorReply("malformed")
        }
        let now = UTCTimestamp.micros(Date())
        switch type {
        case "event_batch":
            guard let batch = try? EventBatch.decode(data), let ack = try? await pipeline.ingest(batch, nowMicros: now) else {
                return XPCServices.errorReply("rejected")  // not acknowledged → the sensor retries in-session
            }
            return ack.encode()
        case "hash_enrichment":
            guard let o = try? StrictJSON.parse(data, maxBytes: 4096), let id = o["original_event_id"]?.stringValue, let sha = o["sha256"]?.stringValue else {
                return XPCServices.errorReply("malformed")
            }
            try? await pipeline.ingestHashEnrichment(originalEventID: id, sha256: sha, nowMicros: now)
            return Data(#"{"ok":true}"#.utf8)
        case "health":
            guard let o = try? StrictJSON.parse(data, maxBytes: 16 * 1024), let snap = o["snapshot"],
                let s = try? JSONDecoder().decode(SensorHealthSnapshot.self, from: snap.canonicalData())
            else { return XPCServices.errorReply("malformed") }
            await health.update(s)
            return Data(#"{"ok":true}"#.utf8)
        default:
            return XPCServices.errorReply("unknown_type")
        }
    }
}

/// NSXPC listener for one Mach service, with a code-signing requirement
/// enforced by the OS for every incoming connection.
public final class DaemonXPCService: NSObject, NSXPCListenerDelegate, HachimanDaemonXPC, @unchecked Sendable {
    let listener: NSXPCListener
    let requirement: String
    let handler: @Sendable (Data, uid_t) async -> Data
    private let uidKey = "hachiman.peer.uid"

    public init(name: String, requirement: String, handler: @escaping @Sendable (Data, uid_t) async -> Data) {
        listener = NSXPCListener(machServiceName: name)
        self.requirement = requirement
        self.handler = handler
        super.init()
        listener.delegate = self
    }

    public func resume() { listener.resume() }

    public func listener(_ listener: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
        guard !requirement.isEmpty else { return false }  // fail closed without a configured requirement
        c.setCodeSigningRequirement(requirement)
        c.exportedInterface = NSXPCInterface(with: HachimanDaemonXPC.self)
        c.exportedObject = ConnectionProxy(uid: c.effectiveUserIdentifier, handler: handler)
        c.resume()
        return true
    }

    public func request(_ payload: Data, reply: @escaping @Sendable (Data) -> Void) { reply(XPCServices.errorReply("unbound")) }
}

final class ConnectionProxy: NSObject, HachimanDaemonXPC, @unchecked Sendable {
    let uid: uid_t
    let handler: @Sendable (Data, uid_t) async -> Data
    init(uid: uid_t, handler: @escaping @Sendable (Data, uid_t) async -> Data) {
        self.uid = uid
        self.handler = handler
    }
    func request(_ payload: Data, reply: @escaping @Sendable (Data) -> Void) {
        guard payload.count <= XPCServices.maxPayload else { return reply(XPCServices.errorReply("too_large")) }
        let uid = self.uid
        let handler = self.handler
        Task { reply(await handler(payload, uid)) }
    }
}
