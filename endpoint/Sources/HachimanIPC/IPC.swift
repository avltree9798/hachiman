import Foundation
import HachimanDomain

public struct IPCError: Error, Sendable, Equatable, CustomStringConvertible {
    public let reason: String
    public var description: String { "IPC error: \(reason)" }
    init(_ r: String) { reason = r }
}

enum Validate {
    static func uuid(_ s: String?) -> Bool {
        guard let s, s.utf8.count == 36 else { return false }
        for (i, c) in s.utf8.enumerated() {
            if [8, 13, 18, 23].contains(i) { if c != UInt8(ascii: "-") { return false } } else if !Hex.isLowerHex(c) { return false }
        }
        return true
    }
    static func token(_ s: String?, max: Int) -> Bool {
        guard let s, (1...max).contains(s.utf8.count) else { return false }
        return s.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) || (0x61...0x7A).contains($0) || $0 == 0x2D || $0 == 0x2E || $0 == 0x5F }
    }
}

/// Result codes of `es_new_client`, shared by sensor and daemon so status logic
/// is testable without EndpointSecurity (REQ-EPT-019 distinguishes them).
public enum ESClientResult: String, Sendable, Codable {
    case success, errNotEntitled, errNotPermitted, errNotPrivileged, errTooManyClients, errInvalidArgument, errInternal
    case notAttempted
}

/// Evidence about the sensor's Full Disk Access, obtained only through supported
/// verification (a fresh ES client creation result or a documented OS signal).
/// It is never inferred from root status, profiles, an idle stream or unrelated
/// file errors (REQ-EPT-019).
public enum FDAEvidence: Sendable, Equatable, Codable {
    case unknown
    case granted(verifiedAtMicros: Int64)
    case denied(observedAtMicros: Int64)
    case revoked(observedAtMicros: Int64)
}

public struct SensorHealthSnapshot: Sendable, Equatable, Codable {
    public enum ExtensionState: String, Sendable, Codable {
        case notInstalled, awaitingUserApproval, denied, activatedEnabled, activatedDisabled, uninstalling, replacementPending
    }

    /// Mandatory P0 baseline subscriptions on macOS 26 (REQ-EPT-005).
    public static let requiredSubscriptions: Set<String> = [
        "NOTIFY_EXEC", "NOTIFY_FORK", "NOTIFY_EXIT", "NOTIFY_BTM_LAUNCH_ITEM_ADD", "NOTIFY_BTM_LAUNCH_ITEM_REMOVE",
        "NOTIFY_XP_MALWARE_DETECTED", "NOTIFY_XP_MALWARE_REMEDIATED", "NOTIFY_GATEKEEPER_USER_OVERRIDE", "NOTIFY_TCC_MODIFY",
    ]

    public var extensionState: ExtensionState
    public var clientResult: ESClientResult
    public var fdaEvidence: FDAEvidence
    public var mandatorySubscriptions: Set<String>
    public var activeSubscriptions: Set<String>
    public var sessionAlive: Bool
    public var ipcConnected: Bool
    public var lastHeartbeatMicros: Int64
    public var eventLossRatio: Double
    public var hashCoverageRatio: Double

    public init(
        extensionState: ExtensionState, clientResult: ESClientResult, fdaEvidence: FDAEvidence,
        mandatorySubscriptions: Set<String>, activeSubscriptions: Set<String>, sessionAlive: Bool, ipcConnected: Bool,
        lastHeartbeatMicros: Int64, eventLossRatio: Double, hashCoverageRatio: Double
    ) {
        self.extensionState = extensionState
        self.clientResult = clientResult
        self.fdaEvidence = fdaEvidence
        self.mandatorySubscriptions = mandatorySubscriptions
        self.activeSubscriptions = activeSubscriptions
        self.sessionAlive = sessionAlive
        self.ipcConnected = ipcConnected
        self.lastHeartbeatMicros = lastHeartbeatMicros
        self.eventLossRatio = eventLossRatio
        self.hashCoverageRatio = hashCoverageRatio
    }
}

// MARK: - Sensor → daemon event batches (REQ-EPT-007)

public struct EventBatch: Sendable, Equatable {
    public static let protocolVersion: Int64 = 1
    public static let maxEvents = 512
    public static let maxBytes = 256 * 1024

    public let session: String
    public let bootID: String
    public let firstOrdinal: UInt64
    public let lastOrdinal: UInt64
    public let events: [JSONValue]

    public init(session: String, bootID: String, firstOrdinal: UInt64, lastOrdinal: UInt64, events: [JSONValue]) {
        self.session = session
        self.bootID = bootID
        self.firstOrdinal = firstOrdinal
        self.lastOrdinal = lastOrdinal
        self.events = events
    }

    public func encode() -> Data {
        JSONValue.object([
            "v": .int(Self.protocolVersion), "type": "event_batch", "session": .string(session), "boot_id": .string(bootID),
            "first": .int(Int64(clamping: firstOrdinal)), "last": .int(Int64(clamping: lastOrdinal)), "events": .array(events),
        ]).canonicalData()
    }

    public static func decode(_ data: Data) throws -> EventBatch {
        guard data.count <= maxBytes else { throw IPCError("batch too large") }
        guard let v = try? StrictJSON.parse(data, maxBytes: maxBytes), let o = v.objectValue,
            Set(o.keys) == ["v", "type", "session", "boot_id", "first", "last", "events"]
        else { throw IPCError("malformed batch") }
        guard o["v"] == .int(protocolVersion) else { throw IPCError("unsupported protocol version") }
        guard o["type"] == "event_batch" else { throw IPCError("unexpected message type") }
        guard let s = o["session"]?.stringValue, Validate.uuid(s) else { throw IPCError("invalid session") }
        guard let boot = o["boot_id"]?.stringValue, Validate.token(boot, max: 64) else { throw IPCError("invalid boot id") }
        guard let f = o["first"]?.intValue, let l = o["last"]?.intValue, f >= 1, l >= f else { throw IPCError("invalid ordinals") }
        guard let ev = o["events"]?.arrayValue, ev.count <= maxEvents, Int64(ev.count) == l - f + 1 else {
            throw IPCError("event count does not match ordinal range")
        }
        guard ev.allSatisfy({ $0.objectValue != nil }) else { throw IPCError("events must be objects") }
        return EventBatch(session: s, bootID: boot, firstOrdinal: UInt64(f), lastOrdinal: UInt64(l), events: ev)
    }
}

public struct BatchAck: Sendable, Equatable {
    public let session: String
    public let lastOrdinal: UInt64
    public init(session: String, lastOrdinal: UInt64) {
        self.session = session
        self.lastOrdinal = lastOrdinal
    }
    public func encode() -> Data {
        JSONValue.object(["v": .int(1), "type": "batch_ack", "session": .string(session), "last": .int(Int64(clamping: lastOrdinal))]).canonicalData()
    }
    public static func decode(_ data: Data) throws -> BatchAck {
        guard let o = (try? StrictJSON.parse(data, maxBytes: 1024))?.objectValue, Set(o.keys) == ["v", "type", "session", "last"],
            o["v"] == .int(1), o["type"] == "batch_ack", let s = o["session"]?.stringValue, Validate.uuid(s),
            let l = o["last"]?.intValue, l >= 0
        else { throw IPCError("malformed ack") }
        return BatchAck(session: s, lastOrdinal: UInt64(l))
    }
}

/// Daemon side. The caller acknowledges only after durable commit, so the
/// sender retries unacknowledged batches. Duplicates are re-acknowledged and
/// not reprocessed. Missing ordinals are recorded as gaps, never as "no activity".
public struct BatchReceiver: Sendable {
    public enum Decision: Sendable, Equatable {
        case process(gapBefore: UInt64)
        case duplicate
        case reject(Reason)
    }
    public enum Reason: Sendable, Equatable { case overlap }
    public struct Stats: Sendable, Equatable {
        public var gapEvents: UInt64 = 0
        public var duplicates = 0
        public var sessionChanges = 0
    }

    public private(set) var currentSession: String?
    public private(set) var lastCommitted: UInt64 = 0
    public private(set) var stats = Stats()

    public init() {}

    public func classify(_ b: EventBatch) -> Decision {
        guard b.session == currentSession else { return .process(gapBefore: b.firstOrdinal - 1) }
        if b.lastOrdinal <= lastCommitted { return .duplicate }
        if b.firstOrdinal <= lastCommitted { return .reject(.overlap) }
        return .process(gapBefore: b.firstOrdinal - lastCommitted - 1)
    }

    public mutating func noteDuplicate() { stats.duplicates += 1 }

    /// Call after the batch's events are durably committed.
    public mutating func committed(_ b: EventBatch) {
        if b.session != currentSession {
            if currentSession != nil { stats.sessionChanges += 1 }
            currentSession = b.session
            lastCommitted = 0
        }
        guard b.lastOrdinal > lastCommitted, b.firstOrdinal > lastCommitted else { return }
        stats.gapEvents += b.firstOrdinal - lastCommitted - 1
        lastCommitted = b.lastOrdinal
    }
}

/// Sensor side: bounded queue and in-flight window. Overflow drops are
/// counted and still consume ordinals, so the loss shows up as a gap downstream.
public struct BatchSender: Sendable {
    public struct Stats: Sendable, Equatable { public var overflowDropped = 0 }
    public let session: String
    public let bootID: String
    let capacity: Int
    let maxBatch: Int
    let maxInFlight: Int
    var nextOrdinal: UInt64 = 1
    var queue: [(UInt64, JSONValue)] = []
    var inFlight: [EventBatch] = []
    public private(set) var stats = Stats()

    public init(session: String, bootID: String, capacity: Int, maxBatch: Int, maxInFlight: Int) {
        self.session = session
        self.bootID = bootID
        self.capacity = max(1, capacity)
        self.maxBatch = max(1, min(maxBatch, EventBatch.maxEvents))
        self.maxInFlight = max(1, maxInFlight)
    }

    public var queueDepth: Int { queue.count }

    /// Returns the ordinal assigned, or nil if the event was dropped because the queue was full.
    @discardableResult
    public mutating func enqueue(_ event: JSONValue) -> UInt64? {
        let ord = nextOrdinal
        nextOrdinal += 1
        guard queue.count < capacity else {
            stats.overflowDropped += 1
            return nil
        }
        queue.append((ord, event))
        return ord
    }

    /// Next contiguous run of ordinals, if the in-flight window allows it.
    public mutating func nextBatch() -> EventBatch? {
        guard inFlight.count < maxInFlight, let first = queue.first else { return nil }
        var run = [first]
        var i = 1
        while i < queue.count, run.count < maxBatch, queue[i].0 == run.last!.0 + 1 {
            run.append(queue[i])
            i += 1
        }
        queue.removeFirst(run.count)
        let b = EventBatch(session: session, bootID: bootID, firstOrdinal: run.first!.0, lastOrdinal: run.last!.0, events: run.map(\.1))
        inFlight.append(b)
        return b
    }

    public mutating func acknowledge(lastOrdinal: UInt64) { inFlight.removeAll { $0.lastOrdinal <= lastOrdinal } }

    public func retryUnacknowledged() -> [EventBatch] { inFlight }
}

// MARK: - Kernel drop detection (REQ-EPT-008)

public struct KernelSequenceTracker: Sendable {
    public struct Drops: Sendable, Equatable {
        public var typeDropped: UInt64
        public var globalDropped: UInt64
        public init(typeDropped: UInt64, globalDropped: UInt64) {
            self.typeDropped = typeDropped
            self.globalDropped = globalDropped
        }
    }
    var lastByType: [UInt32: UInt64] = [:]
    var lastGlobal: UInt64?
    public private(set) var totals = Drops(typeDropped: 0, globalDropped: 0)

    public init() {}

    /// `seq` is es_message_t.seq_num (per event type) and `globalSeq` is global_seq_num.
    public mutating func observe(eventType: UInt32, seq: UInt64, globalSeq: UInt64) -> Drops {
        var d = Drops(typeDropped: 0, globalDropped: 0)
        if let last = lastByType[eventType], seq > last + 1 { d.typeDropped = seq - last - 1 }
        if let g = lastGlobal, globalSeq > g + 1 { d.globalDropped = globalSeq - g - 1 }
        lastByType[eventType] = max(seq, lastByType[eventType] ?? 0)
        lastGlobal = max(globalSeq, lastGlobal ?? 0)
        totals.typeDropped += d.typeDropped
        totals.globalDropped += d.globalDropped
        return d
    }

    /// Baselines reset on a new ES client session; totals are preserved.
    public mutating func resetForNewClient() {
        lastByType = [:]
        lastGlobal = nil
    }
}

// MARK: - Code-signing peer requirement (REQ-EPT-033)

public struct PeerRequirement: Sendable, Equatable {
    public let teamID: String
    public let identifier: String

    public init(teamID: String, identifier: String) throws {
        let t = Array(teamID.utf8)
        guard t.count == 10, t.allSatisfy({ (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) }) else { throw IPCError("invalid team id") }
        let i = Array(identifier.utf8)
        guard (1...255).contains(i.count),
            i.allSatisfy({ (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) || (0x61...0x7A).contains($0) || $0 == 0x2E || $0 == 0x2D })
        else { throw IPCError("invalid identifier") }
        self.teamID = teamID
        self.identifier = identifier
    }

    /// For NSXPCConnection.setCodeSigningRequirement. Inputs are validated so the
    /// requirement language cannot be injected.
    public var requirementString: String {
        #"anchor apple generic and identifier ""# + identifier + #"" and certificate leaf[subject.OU] = ""# + teamID + #"""#
    }
}

/// One-time enrolment token (`hme_` + 43 base64url characters). Redacted in
/// every description, so it can never reach logs or error messages.
public struct FleetToken: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    public let value: String
    public init?(_ raw: String) {
        let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard t.hasPrefix("hme_") else { return nil }
        let body = t.utf8.dropFirst(4)
        guard body.count == 43, body.allSatisfy({ (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) || (0x61...0x7A).contains($0) || $0 == 0x2D || $0 == 0x5F })
        else { return nil }
        value = t
    }
    public var description: String { "FleetToken(<redacted>)" }
    public var debugDescription: String { description }
}

// MARK: - UI → daemon allowlisted protocol (REQ-ARC-002, REQ-EPT-034)

public enum UIRequest: Sendable, Equatable {
    case status
    case listAlerts(status: AlertStatus?, limit: Int, cursor: String?)
    case alertDetail(alertID: String)
    case setAlertStatus(alertID: String, status: AlertStatus, reason: String?)
    case listRules
    case setRuleEnabled(ruleID: String, enabled: Bool)
    case huntEvents(kind: String?, sinceMicros: Int64?, untilMicros: Int64?, sha256: String?, signingID: String?, limit: Int, cursor: String?)
    case exportAlerts(format: ExportFormat)
    case deleteLocalData
    case fleetStatus
    case fleetConfigure(baseURL: String)
    case fleetEnrol(token: FleetToken)
    case fleetUnenrol
    case fleetRepin

    public enum ExportFormat: String, Sendable { case json, csv }

    /// Read-only queries are separated from changes. Changes need an authorised
    /// administrator, checked by the daemon per method (REQ-EPT-030/033).
    public var isReadOnly: Bool {
        switch self {
        case .status, .listAlerts, .alertDetail, .listRules, .huntEvents, .exportAlerts, .fleetStatus: true
        case .setAlertStatus, .setRuleEnabled, .deleteLocalData, .fleetConfigure, .fleetEnrol, .fleetUnenrol, .fleetRepin: false
        }
    }

    public static func decode(_ data: Data) throws -> UIRequest {
        guard data.count <= 16 * 1024, let o = (try? StrictJSON.parse(data, maxBytes: 16 * 1024))?.objectValue else {
            throw IPCError("malformed request")
        }
        guard o["v"] == .int(1) else { throw IPCError("unsupported protocol version") }
        guard let method = o["method"]?.stringValue else { throw IPCError("missing method") }
        func keys(_ allowed: Set<String>) throws {
            guard Set(o.keys).subtracting(["v", "method"]).isSubset(of: allowed) else { throw IPCError("unexpected parameter") }
        }
        func limit() throws -> Int {
            guard let l = o["limit"] else { return 50 }
            guard let v = l.intValue, (1...100).contains(v) else { throw IPCError("limit must be 1..100") }
            return Int(v)
        }
        func cursor() throws -> String? {
            guard let c = o["cursor"] else { return nil }
            guard let s = c.stringValue, Validate.token(s, max: 128) else { throw IPCError("invalid cursor") }
            return s
        }
        func alertID() throws -> String {
            guard let s = o["alert_id"]?.stringValue, Validate.uuid(s) else { throw IPCError("invalid alert id") }
            return s
        }
        func status(_ key: String) throws -> AlertStatus? {
            guard let v = o[key] else { return nil }
            guard let s = v.stringValue, let st = AlertStatus(rawValue: s) else { throw IPCError("invalid status") }
            return st
        }
        switch method {
        case "status":
            try keys([])
            return .status
        case "list_alerts":
            try keys(["status", "limit", "cursor"])
            return .listAlerts(status: try status("status"), limit: try limit(), cursor: try cursor())
        case "alert_detail":
            try keys(["alert_id"])
            return .alertDetail(alertID: try alertID())
        case "set_alert_status":
            try keys(["alert_id", "status", "reason"])
            guard let st = try status("status") else { throw IPCError("status required") }
            var reason: String?
            if let r = o["reason"] {
                guard let s = r.stringValue, s.count <= 512 else { throw IPCError("invalid reason") }
                reason = s
            }
            return .setAlertStatus(alertID: try alertID(), status: st, reason: reason)
        case "list_rules":
            try keys([])
            return .listRules
        case "set_rule_enabled":
            try keys(["rule_id", "enabled"])
            guard let id = o["rule_id"]?.stringValue, Validate.token(id, max: 20), let e = o["enabled"]?.boolValue else { throw IPCError("invalid rule toggle") }
            return .setRuleEnabled(ruleID: id, enabled: e)
        case "hunt_events":
            try keys(["kind", "since", "until", "sha256", "signing_id", "limit", "cursor"])
            func opt(_ k: String, max: Int) throws -> String? {
                guard let v = o[k] else { return nil }
                guard let s = v.stringValue, Validate.token(s, max: max) else { throw IPCError("invalid \(k)") }
                return s
            }
            func time(_ k: String) throws -> Int64? {
                guard let v = o[k] else { return nil }
                guard let s = v.stringValue, let t = UTCTimestamp.parseMicros(s) else { throw IPCError("invalid \(k)") }
                return t
            }
            let sha = try opt("sha256", max: 64)
            if let sha, SHA256Digest(hex: sha) == nil { throw IPCError("invalid sha256") }
            return .huntEvents(
                kind: try opt("kind", max: 64), sinceMicros: try time("since"), untilMicros: try time("until"), sha256: sha,
                signingID: try opt("signing_id", max: 255), limit: try limit(), cursor: try cursor())
        case "export_alerts":
            try keys(["format"])
            guard let f = o["format"]?.stringValue, let fmt = ExportFormat(rawValue: f) else { throw IPCError("invalid format") }
            return .exportAlerts(format: fmt)
        case "delete_local_data":
            try keys([])
            return .deleteLocalData
        case "fleet_status":
            try keys([])
            return .fleetStatus
        case "fleet_configure":
            try keys(["base_url"])
            guard let u = o["base_url"]?.stringValue, u.utf8.count <= 2048, u.hasPrefix("https://") else { throw IPCError("base_url must be https") }
            return .fleetConfigure(baseURL: u)
        case "fleet_enrol":
            try keys(["token"])
            guard let t = o["token"]?.stringValue, let tok = FleetToken(t) else { throw IPCError("invalid enrolment token") }
            return .fleetEnrol(token: tok)
        case "fleet_unenrol":
            try keys([])
            return .fleetUnenrol
        case "fleet_repin":
            try keys([])
            return .fleetRepin
        default:
            // There is no arbitrary command, path, hash or shell method (REQ-EPT-031/034).
            throw IPCError("unknown method")
        }
    }
}
