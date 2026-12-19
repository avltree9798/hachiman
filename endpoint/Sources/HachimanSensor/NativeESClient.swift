#if os(macOS)
import Darwin
import EndpointSecurity
import Foundation
import HachimanDomain
import HachimanIPC

/// Projects ES C messages into owned Swift values inside the callback
/// (REQ-EPT-006). Nothing borrowed escapes. Versioned fields are read only when
/// `msg.version` allows (gates checked against the installed SDK headers),
/// strings are length-bounded, and no blocking work happens here.
enum ESProjection {
    static let maxString = 4096

    static func str(_ t: es_string_token_t, max: Int = maxString) -> String? {
        guard t.length > 0, let p = t.data else { return nil }
        let n = min(t.length, max)
        return String(decoding: UnsafeRawBufferPointer(start: p, count: n), as: UTF8.self)
    }

    static func path(_ f: UnsafeMutablePointer<es_file_t>?) -> String? {
        guard let f else { return nil }
        return str(f.pointee.path)
    }

    static func micros(_ ts: timespec) -> Int64 { Int64(ts.tv_sec) * 1_000_000 + Int64(ts.tv_nsec) / 1000 }

    static func tokenKey(_ t: audit_token_t) -> JSONValue {
        ["pid": .int(Int64(audit_token_to_pid(t))), "pid_version": .int(Int64(audit_token_to_pidversion(t)))]
    }

    static func cdhash(_ p: UnsafePointer<es_process_t>) -> String? {
        var h = p.pointee.cdhash
        let bytes = withUnsafeBytes(of: &h) { Array($0) }
        return CDHash(bytes: bytes)?.hex  // all-zero / invalid → unknown, never a fake digest
    }

    /// Identity of `p`. For exec this is called on the exec *target*, so the
    /// CDHash and flags belong to the new image, not the pre-exec actor (REQ-EPT-009/011).
    static func process(_ p: UnsafePointer<es_process_t>, version: UInt32) -> JSONValue {
        var o: [String: JSONValue] = [
            "pid": .int(Int64(audit_token_to_pid(p.pointee.audit_token))),
            "pid_version": .int(Int64(audit_token_to_pidversion(p.pointee.audit_token))),
            "uid": .int(Int64(audit_token_to_euid(p.pointee.audit_token))),
            "ppid": .int(Int64(p.pointee.ppid)),
            "signing_flags": .int(Int64(p.pointee.codesigning_flags)),
            "is_platform_binary": .bool(p.pointee.is_platform_binary),
        ]
        if let exe = path(p.pointee.executable) {
            o["executable_path"] = .string(exe)
            if let b = Text.basename(exe) { o["executable_basename"] = .string(b) }
            o["executable_path_truncated"] = .bool(p.pointee.executable.pointee.path_truncated)
        }
        if let s = str(p.pointee.signing_id, max: 255) { o["signing_id"] = .string(s) }
        if let t = str(p.pointee.team_id, max: 32) { o["team_id"] = .string(t) }
        if let c = cdhash(p) { o["cdhash"] = .string(c) }
        if version >= 3 { o["start_time"] = .int(Int64(p.pointee.start_time.tv_sec) * 1_000_000 + Int64(p.pointee.start_time.tv_usec)) }
        if version >= 4 { o["parent"] = tokenKey(p.pointee.parent_audit_token) }
        return .object(o)
    }

    static func project(_ m: UnsafePointer<es_message_t>) -> (JSONValue, HashRequest?)? {
        let msg = m.pointee
        let v = msg.version
        var o: [String: JSONValue] = [
            "occurred_at": .string(UTCTimestamp.format(micros: micros(msg.time))),
            "es": ["type": .int(Int64(msg.event_type.rawValue)), "version": .int(Int64(v))],
        ]
        var hash: HashRequest?
        switch msg.event_type {
        case ES_EVENT_TYPE_NOTIFY_EXEC:
            let target = msg.event.exec.target
            o["kind"] = "process.exec"
            o["process"] = process(target, version: v)
            o["actor"] = process(msg.process, version: v)
            var ctx: [String: JSONValue] = [:]
            if v >= 2, let script = msg.event.exec.script, let sp = path(script) { ctx["script_path"] = .string(sp) }
            if v >= 3, let cwd = path(msg.event.exec.cwd) { ctx["working_directory"] = .string(cwd) }
            if !ctx.isEmpty { o["context"] = .object(ctx) }
            // Command-line arguments are not captured by default (REQ-EPT-026).
            if let exe = path(target.pointee.executable), !target.pointee.executable.pointee.path_truncated {
                hash = HashRequest(path: exe, observed: FileIdentity(target.pointee.executable.pointee.stat), isPlatformBinary: target.pointee.is_platform_binary)
            }
        case ES_EVENT_TYPE_NOTIFY_FORK:
            o["kind"] = "process.fork"
            o["process"] = process(msg.event.fork.child, version: v)
            o["actor"] = process(msg.process, version: v)
        case ES_EVENT_TYPE_NOTIFY_EXIT:
            o["kind"] = "process.exit"
            o["process"] = process(msg.process, version: v)
            o["exit_status"] = .int(Int64(msg.event.exit.stat))
        case ES_EVENT_TYPE_NOTIFY_CREATE:
            o["kind"] = "file.create"
            o["process"] = process(msg.process, version: v)
            let c = msg.event.create
            if c.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE, let p = path(c.destination.existing_file) {
                o["target"] = ["path": .string(p), "action": "create"]
            } else if let dir = path(c.destination.new_path.dir), let name = str(c.destination.new_path.filename, max: 1024) {
                o["target"] = ["path": .string(dir + "/" + name), "action": "create"]
            }
        case ES_EVENT_TYPE_NOTIFY_RENAME:
            o["kind"] = "file.rename"
            o["process"] = process(msg.process, version: v)
            var t: [String: JSONValue] = ["action": "rename"]
            if let src = path(msg.event.rename.source) { t["source_path"] = .string(src) }
            if msg.event.rename.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE, let d = path(msg.event.rename.destination.existing_file) {
                t["path"] = .string(d)
            } else if let dir = path(msg.event.rename.destination.new_path.dir), let n = str(msg.event.rename.destination.new_path.filename, max: 1024) {
                t["path"] = .string(dir + "/" + n)
            }
            o["target"] = .object(t)
        case ES_EVENT_TYPE_NOTIFY_UNLINK:
            o["kind"] = "file.unlink"
            o["process"] = process(msg.process, version: v)
            if let p = path(msg.event.unlink.target) { o["target"] = ["path": .string(p), "action": "unlink"] }
        case ES_EVENT_TYPE_NOTIFY_CLOSE:
            guard msg.event.close.modified else { return nil }  // write/modified-close only (REQ-EPT-005)
            o["kind"] = "file.write"
            o["process"] = process(msg.process, version: v)
            if let p = path(msg.event.close.target) { o["target"] = ["path": .string(p), "action": "modified_close"] }
        case ES_EVENT_TYPE_NOTIFY_OPEN:
            // Delivered only by CredentialAccessClient, for credential-store paths (inverted target muting).
            o["kind"] = "file.open"
            o["process"] = process(msg.process, version: v)
            if let p = path(msg.event.open.file) { o["target"] = ["path": .string(p), "action": "open"] }
        case ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD, ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_REMOVE:
            let add = msg.event_type == ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD
            o["kind"] = add ? "persistence.add" : "persistence.remove"
            let item = add ? msg.event.btm_launch_item_add.pointee.item : msg.event.btm_launch_item_remove.pointee.item
            let instigator = add ? msg.event.btm_launch_item_add.pointee.instigator : msg.event.btm_launch_item_remove.pointee.instigator
            let actor: UnsafePointer<es_process_t> = instigator.map { UnsafePointer($0) } ?? UnsafePointer(msg.process)
            o["process"] = process(actor, version: v)
            var pers: [String: JSONValue] = [
                "item_type": .int(Int64(item.pointee.item_type.rawValue)), "action": add ? "add" : "remove",
                "legacy": .bool(item.pointee.legacy), "managed": .bool(item.pointee.managed), "uid": .int(Int64(item.pointee.uid)),
            ]
            if let u = str(item.pointee.item_url) { pers["url"] = .string(u) }
            if let a = str(item.pointee.app_url) { pers["app_url"] = .string(a) }
            if add, let e = str(msg.event.btm_launch_item_add.pointee.executable_path) { pers["executable_path"] = .string(e) }
            o["persistence"] = .object(pers)
        case ES_EVENT_TYPE_NOTIFY_XP_MALWARE_DETECTED:
            let x = msg.event.xp_malware_detected.pointee
            o["kind"] = "security.xprotect_detected"
            o["process"] = process(msg.process, version: v)
            var s: [String: JSONValue] = [:]
            if let id = str(x.malware_identifier, max: 256) { s["malware_identifier"] = .string(id) }
            if let p = str(x.detected_path) { s["detected_path"] = .string(p) }
            if let i = str(x.incident_identifier, max: 128) { s["incident_identifier"] = .string(i) }
            if let sv = str(x.signature_version, max: 64) { s["signature_version"] = .string(sv) }
            if v >= 10, let de = str(x.detected_executable) { s["detected_executable"] = .string(de) }
            o["security"] = ["xprotect": .object(s)]
        case ES_EVENT_TYPE_NOTIFY_XP_MALWARE_REMEDIATED:
            let x = msg.event.xp_malware_remediated.pointee
            o["kind"] = "security.xprotect_remediated"
            o["process"] = process(msg.process, version: v)
            var s: [String: JSONValue] = ["remediation_result": .string(x.success ? "success" : "failure")]
            if let id = str(x.malware_identifier, max: 256) { s["malware_identifier"] = .string(id) }
            if let a = str(x.action_type, max: 64) { s["action_type"] = .string(a) }
            if let p = str(x.remediated_path) { s["remediated_path"] = .string(p) }
            o["security"] = ["xprotect": .object(s)]
        case ES_EVENT_TYPE_NOTIFY_GATEKEEPER_USER_OVERRIDE:
            let g = msg.event.gatekeeper_user_override.pointee
            o["kind"] = "security.gatekeeper_override"
            o["process"] = process(msg.process, version: v)
            let p = g.file_type == ES_GATEKEEPER_USER_OVERRIDE_FILE_TYPE_PATH ? str(g.file.file_path) : path(g.file.file)
            var s: [String: JSONValue] = [:]
            if let p { s["path"] = .string(p) }
            o["security"] = ["gatekeeper": .object(s)]
        case ES_EVENT_TYPE_NOTIFY_TCC_MODIFY:
            let t = msg.event.tcc_modify.pointee
            o["kind"] = "security.tcc_modify"
            o["process"] = process(msg.process, version: v)
            var s: [String: JSONValue] = [
                "update_type": .int(Int64(t.update_type.rawValue)), "right_code": .int(Int64(t.right.rawValue)),
                "reason_code": .int(Int64(t.reason.rawValue)),
            ]
            if let svc = str(t.service, max: 128) { s["service"] = .string(svc) }
            if let id = str(t.identity, max: 1024) { s["identity"] = .string(id) }
            if let r = t.responsible, let sid = str(r.pointee.signing_id, max: 255) { s["responsible_signing_id"] = .string(sid) }
            o["security"] = ["tcc": .object(s)]
        default:
            return nil
        }
        return (.object(o), hash)
    }
}

public struct HashRequest: Sendable {
    public let path: String
    public let observed: FileIdentity
    public let isPlatformBinary: Bool
    public init(path: String, observed: FileIdentity, isPlatformBinary: Bool) {
        self.path = path
        self.observed = observed
        self.isPlatformBinary = isPlatformBinary
    }
}

/// First-party EndpointSecurity client: notification-only in P0, with no AUTH
/// subscriptions (REQ-EPT-004).
public final class NativeESClient: @unchecked Sendable {
    public static let mandatory: [(es_event_type_t, String)] = [
        (ES_EVENT_TYPE_NOTIFY_EXEC, "NOTIFY_EXEC"), (ES_EVENT_TYPE_NOTIFY_FORK, "NOTIFY_FORK"), (ES_EVENT_TYPE_NOTIFY_EXIT, "NOTIFY_EXIT"),
        (ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD, "NOTIFY_BTM_LAUNCH_ITEM_ADD"), (ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_REMOVE, "NOTIFY_BTM_LAUNCH_ITEM_REMOVE"),
        (ES_EVENT_TYPE_NOTIFY_XP_MALWARE_DETECTED, "NOTIFY_XP_MALWARE_DETECTED"), (ES_EVENT_TYPE_NOTIFY_XP_MALWARE_REMEDIATED, "NOTIFY_XP_MALWARE_REMEDIATED"),
        (ES_EVENT_TYPE_NOTIFY_GATEKEEPER_USER_OVERRIDE, "NOTIFY_GATEKEEPER_USER_OVERRIDE"), (ES_EVENT_TYPE_NOTIFY_TCC_MODIFY, "NOTIFY_TCC_MODIFY"),
    ]
    public static let fileCoverage: [(es_event_type_t, String)] = [
        (ES_EVENT_TYPE_NOTIFY_CREATE, "NOTIFY_CREATE"), (ES_EVENT_TYPE_NOTIFY_RENAME, "NOTIFY_RENAME"),
        (ES_EVENT_TYPE_NOTIFY_UNLINK, "NOTIFY_UNLINK"), (ES_EVENT_TYPE_NOTIFY_CLOSE, "NOTIFY_CLOSE"),
    ]
    /// Self-generated high-volume file events muted for verified Hachiman processes
    /// (REQ-EPT-008a). Never exec or security notifications.
    static let selfMutedEvents: [es_event_type_t] = [
        ES_EVENT_TYPE_NOTIFY_CLOSE, ES_EVENT_TYPE_NOTIFY_CREATE, ES_EVENT_TYPE_NOTIFY_RENAME, ES_EVENT_TYPE_NOTIFY_UNLINK,
    ]

    private var client: OpaquePointer?
    private let lock = NSLock()
    private var tracker = KernelSequenceTracker()
    private let onEvent: @Sendable (JSONValue, HashRequest?) -> Void
    private let onDrops: @Sendable (KernelSequenceTracker.Drops) -> Void
    public private(set) var activeSubscriptions: Set<String> = []
    public private(set) var lastResult: ESClientResult = .notAttempted

    /// The callbacks must be non-blocking (bounded enqueue), because they run on
    /// the ES delivery queue.
    /// `onEvent` receives each projected event with its optional hash request, so
    /// the caller can bind the request to the event's ordinal and stable ID.
    public init(onEvent: @escaping @Sendable (JSONValue, HashRequest?) -> Void, onDrops: @escaping @Sendable (KernelSequenceTracker.Drops) -> Void) {
        self.onEvent = onEvent
        self.onDrops = onDrops
    }

    public func start(includeFileEvents: Bool = true) -> ESClientResult {
        lock.lock()
        defer { lock.unlock() }
        guard client == nil else { return lastResult }
        var c: OpaquePointer?
        let res = es_new_client(&c) { [weak self] _, msg in self?.handle(msg) }
        lastResult = Self.map(res)
        guard res == ES_NEW_CLIENT_RESULT_SUCCESS, let c else { return lastResult }
        client = c
        tracker.resetForNewClient()
        if es_clear_cache(c) != ES_CLEAR_CACHE_RESULT_SUCCESS { /* notify-only: cache not used; non-fatal */ }
        var active: Set<String> = []
        for (t, name) in Self.mandatory + (includeFileEvents ? Self.fileCoverage : []) {
            var ev = t
            if es_subscribe(c, &ev, 1) == ES_RETURN_SUCCESS { active.insert(name) }
        }
        activeSubscriptions = active
        return lastResult
    }

    /// Mutes the listed file events for one verified Hachiman process instance.
    /// The caller verifies signing identity and the audit token through
    /// authenticated IPC first. Returns false if muting could not be applied, in
    /// which case the daemon flags degraded mode and filters before persisting.
    public func muteSelfGenerated(auditToken: audit_token_t) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let c = client else { return false }
        var token = auditToken
        var events = Self.selfMutedEvents
        return es_mute_process_events(c, &token, &events, events.count) == ES_RETURN_SUCCESS
    }

    public func stop() {
        lock.lock()
        defer { lock.unlock() }
        if let c = client {
            _ = es_unsubscribe_all(c)
            _ = es_delete_client(c)
        }
        client = nil
        activeSubscriptions = []
        lastResult = .notAttempted
    }

    private func handle(_ msg: UnsafePointer<es_message_t>) {
        let m = msg.pointee
        if m.version >= 4 {
            let drops = lock.withLock { tracker.observe(eventType: m.event_type.rawValue, seq: m.seq_num, globalSeq: m.global_seq_num) }
            if drops.typeDropped > 0 || drops.globalDropped > 0 { onDrops(drops) }
        }
        guard let (event, hash) = ESProjection.project(msg) else { return }
        onEvent(event, hash)  // the caller enqueues the event and hands hashing to the bounded worker (REQ-EPT-013)
    }

    static func map(_ r: es_new_client_result_t) -> ESClientResult {
        switch r {
        case ES_NEW_CLIENT_RESULT_SUCCESS: .success
        case ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED: .errNotEntitled
        case ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED: .errNotPermitted
        case ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED: .errNotPrivileged
        case ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS: .errTooManyClients
        case ES_NEW_CLIENT_RESULT_ERR_INVALID_ARGUMENT: .errInvalidArgument
        default: .errInternal
        }
    }

    deinit { stop() }
}

/// Bounded hashing worker (REQ-EPT-013/013a). One job per file identity; its
/// result fans out to every waiting exec event ID, so concurrent execs of the
/// same file each get enrichment. Queue depth is limited and saturation is
/// reported as an explicit unavailable result. It never blocks the ES callback.
public final class HashWorker: @unchecked Sendable {
    private let queue = DispatchQueue(label: HachimanIdentity.sensor + ".hash", qos: .utility)
    private let lock = NSLock()
    private var waiting: [FileIdentity: [String]] = [:]
    private let maxQueued: Int
    private let maxWaitersPerJob = 64
    private let hasher: ExecutableHasher
    private let cache: HashCache
    private let deliver: @Sendable (String, HashOutcome) -> Void
    public private(set) var saturated = 0

    public init(maxQueued: Int = 256, hasher: ExecutableHasher = ExecutableHasher(), cache: HashCache = HashCache(capacity: 4096),
                deliver: @escaping @Sendable (_ originalEventID: String, HashOutcome) -> Void) {
        self.maxQueued = maxQueued
        self.hasher = hasher
        self.cache = cache
        self.deliver = deliver
    }

    public func submit(_ r: HashRequest, originalEventID: String) {
        enum Decision { case start, joined, saturated }
        let d: Decision = lock.withLock {
            if var w = waiting[r.observed] {
                guard w.count < maxWaitersPerJob else { return .saturated }
                w.append(originalEventID)
                waiting[r.observed] = w
                return .joined
            }
            guard waiting.count < maxQueued else {
                saturated += 1
                return .saturated
            }
            waiting[r.observed] = [originalEventID]
            return .start
        }
        switch d {
        case .joined: return
        case .saturated: deliver(originalEventID, .unavailable(.queueSaturated))
        case .start:
            queue.async { [self] in
                let out = hasher.hash(path: r.path, observed: r.observed, isPlatformBinary: r.isPlatformBinary, cache: cache)
                let ids = lock.withLock { waiting.removeValue(forKey: r.observed) ?? [] }
                for id in ids { deliver(id, out) }
            }
        }
    }
}
#endif
