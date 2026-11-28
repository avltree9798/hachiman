import Foundation
import GRDB
import HachimanCrypto
import HachimanDomain

public enum StoreError: Error, Sendable, Equatable {
    case notFound
    case invalidTransition(String)
    case reasonRequired
    case unsafeLocation(String)
}

public struct EvidenceSnapshot: Sendable, Equatable {
    public let eventID: String
    public let json: String  // bounded, redacted snapshot; never file contents
    public init(eventID: String, json: String) {
        self.eventID = eventID
        self.json = json
    }
}

/// One rule match for one observed execution or event.
public struct MatchRecord: Sendable {
    public let ruleID: String
    public let ruleVersion: Int
    public let severity: Severity
    public let confidence: Confidence
    public let summary: String
    public let deviceID: String
    /// Original exec event ID (EXEC rules) or event ID. This is the join key,
    /// never the fingerprint (REQ-DET-006).
    public let originalEventID: String
    public let occurredAtMicros: Int64
    public let dedupWindowSeconds: Int
    /// Canonical typed identities, most preferred first (e.g. cdhash:…, sha256:…, or a target identity).
    public let identities: [String]
    public let evidence: [EvidenceSnapshot]
    public let coverage: String?

    public init(
        ruleID: String, ruleVersion: Int, severity: Severity, confidence: Confidence, summary: String, deviceID: String,
        originalEventID: String, occurredAtMicros: Int64, dedupWindowSeconds: Int, identities: [String],
        evidence: [EvidenceSnapshot], coverage: String?
    ) {
        self.ruleID = ruleID
        self.ruleVersion = ruleVersion
        self.severity = severity
        self.confidence = confidence
        self.summary = summary
        self.deviceID = deviceID
        self.originalEventID = originalEventID
        self.occurredAtMicros = occurredAtMicros
        self.dedupWindowSeconds = dedupWindowSeconds
        self.identities = identities
        self.evidence = evidence
        self.coverage = coverage
    }
}

public struct MatchResult: Sendable, Equatable {
    public enum Outcome: Sendable, Equatable { case created, aggregated, duplicateExecution }
    public let outcome: Outcome
    public let alertID: String
    public let revision: Int
}

public struct StoredAlert: Sendable, Equatable {
    public let alertID: String
    public let ruleID: String
    public let ruleVersion: Int
    public let severity: Severity
    public let confidence: Confidence
    public let status: AlertStatus
    public let firstSeenMicros: Int64
    public let lastSeenMicros: Int64
    public let occurrenceCount: Int
    public let summary: String
    public let fingerprint: String
    public let revision: Int
}

public struct OutboxMessage: Sendable, Equatable {
    public enum State: String, Sendable { case pending, inflight, delivered, failed }
    public let messageID: String
    public let kind: String
    public let alertID: String?
    public let revision: Int
    public let state: State
    public let payload: String
    public let payloadDigest: String
    public let attempts: Int
    public let nextAttemptMicros: Int64
}

/// Daemon-owned local database (REQ-EPT-027/028). The daemon is the single
/// writer. UI and CLI read through authenticated XPC, never this file directly.
public final class LocalStore: Sendable {
    let writer: any DatabaseWriter
    public static let typedIOCPrefixes = ["cdhash:", "sha256:", "domain:"]
    static let maxOutboxBytes: Int64 = 50 << 20
    static let revisionInterval: Int64 = 15 * 60 * 1_000_000  // DET-EXEC-003

    init(writer: any DatabaseWriter) throws {
        self.writer = writer
        try Schema.migrator().migrate(writer)
    }

    public static func inMemory() throws -> LocalStore {
        var config = Configuration()
        config.foreignKeysEnabled = true
        return try LocalStore(writer: DatabaseQueue(configuration: config))
    }

    /// Opens the production store: a WAL DatabasePool in a private, verified directory.
    public static func open(at location: StoreLocation) throws -> LocalStore {
        try location.prepare()
        var config = Configuration()
        config.foreignKeysEnabled = true
        config.prepareDatabase { db in
            try db.execute(sql: "PRAGMA secure_delete = ON")  // data minimisation; not a secure-erase claim on APFS
        }
        let pool = try DatabasePool(path: location.databasePath, configuration: config)
        try location.verifyDatabaseFiles()
        return try LocalStore(writer: pool)
    }

    // MARK: Alerts (DET-EXEC-001/002/003)

    public func recordMatch(_ m: MatchRecord, nowMicros: Int64? = nil) throws -> MatchResult {
        precondition(!m.identities.isEmpty, "a match needs at least one identity")
        let now = nowMicros ?? UTCTimestamp.micros(Date())
        return try writer.write { db in
            let bucket = Self.floorDiv(m.occurredAtMicros, Int64(m.dedupWindowSeconds) * 1_000_000)
            // 1. Same execution seen again (replay, duplicate IPC, late enrichment).
            if let existing = try String.fetchOne(
                db, sql: "SELECT alert_id FROM alert_occurrences WHERE rule_id = ? AND device_id = ? AND original_event_id = ?",
                arguments: [m.ruleID, m.deviceID, m.originalEventID])
            {
                let added = try Self.addAliases(db, m, bucket: bucket, alertID: existing)
                try Self.addEvidence(db, existing, m.evidence)
                var rev = try Int.fetchOne(db, sql: "SELECT revision FROM alerts WHERE alert_id = ?", arguments: [existing]) ?? 0
                if added {
                    rev += 1
                    try db.execute(sql: "UPDATE alerts SET revision = ?, updated_at = ? WHERE alert_id = ?", arguments: [rev, now, existing])
                    try Self.enqueueRevision(db, alertID: existing, now: now)
                }
                return MatchResult(outcome: .duplicateExecution, alertID: existing, revision: rev)
            }
            // 2. Look up aliases in this bucket. Equivalence comes only from typed identities.
            var candidates: [(String, Int64)] = []
            for identity in m.identities {
                if let row = try Row.fetchOne(
                    db,
                    sql: """
                        SELECT a.alert_id, a.created_at FROM alert_ioc_aliases x JOIN alerts a ON a.alert_id = x.alert_id
                        WHERE x.rule_id = ? AND x.device_id = ? AND x.identity = ? AND x.bucket = ?
                        """, arguments: [m.ruleID, m.deviceID, identity, bucket])
                {
                    let id: String = row["alert_id"]
                    if !candidates.contains(where: { $0.0 == id }) { candidates.append((id, row["created_at"])) }
                }
            }
            let outcome: MatchResult.Outcome
            let alertID: String
            if candidates.isEmpty {
                alertID = UUID().uuidString.lowercased()
                let primary = m.identities[0]
                let fingerprint = "\(m.ruleID)|\(m.deviceID)|\(primary)|\(bucket)"
                let seq = (try Int64.fetchOne(db, sql: "SELECT COALESCE(MAX(created_seq), 0) + 1 FROM alerts")) ?? 1
                try db.execute(
                    sql: """
                        INSERT INTO alerts (alert_id, rule_id, rule_version, device_id, severity, confidence, status, first_seen_at,
                          last_seen_at, occurrence_count, summary, fingerprint, primary_identity, revision, coverage, created_at, created_seq, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, 1, ?, ?, ?, 1, ?, ?, ?, ?)
                        """,
                    arguments: [
                        alertID, m.ruleID, m.ruleVersion, m.deviceID, m.severity.rawValue, m.confidence.rawValue, m.occurredAtMicros,
                        m.occurredAtMicros, String(m.summary.prefix(512)), fingerprint, primary, m.coverage, now, seq, now,
                    ])
                outcome = .created
            } else {
                // Deterministic choice: earliest created, then UUID. Keep IDs stable; record the relationship.
                let sorted = candidates.sorted { $0.1 != $1.1 ? $0.1 < $1.1 : $0.0 < $1.0 }
                alertID = sorted[0].0
                for other in sorted.dropFirst() {
                    try db.execute(sql: "INSERT OR IGNORE INTO alert_relations (alert_id, related_alert_id) VALUES (?, ?)", arguments: [alertID, other.0])
                    try db.execute(sql: "INSERT OR IGNORE INTO alert_relations (alert_id, related_alert_id) VALUES (?, ?)", arguments: [other.0, alertID])
                }
                try db.execute(
                    sql: """
                        UPDATE alerts SET occurrence_count = occurrence_count + 1,
                          first_seen_at = MIN(first_seen_at, ?), last_seen_at = MAX(last_seen_at, ?),
                          revision = revision + 1, updated_at = ? WHERE alert_id = ?
                        """, arguments: [m.occurredAtMicros, m.occurredAtMicros, now, alertID])
                outcome = .aggregated
            }
            try db.execute(
                sql: "INSERT INTO alert_occurrences (rule_id, device_id, original_event_id, alert_id, occurred_at) VALUES (?, ?, ?, ?, ?)",
                arguments: [m.ruleID, m.deviceID, m.originalEventID, alertID, m.occurredAtMicros])
            _ = try Self.addAliases(db, m, bucket: bucket, alertID: alertID)
            try Self.addEvidence(db, alertID, m.evidence)
            try Self.enqueueRevision(db, alertID: alertID, now: now)
            let rev = try Int.fetchOne(db, sql: "SELECT revision FROM alerts WHERE alert_id = ?", arguments: [alertID]) ?? 1
            return MatchResult(outcome: outcome, alertID: alertID, revision: rev)
        }
    }

    /// Inserts missing aliases for this bucket. An alias already owned by
    /// another alert is left alone (stable IDs). Returns true if any were added.
    static func addAliases(_ db: Database, _ m: MatchRecord, bucket: Int64, alertID: String) throws -> Bool {
        var added = false
        for identity in m.identities {
            try db.execute(
                sql: "INSERT OR IGNORE INTO alert_ioc_aliases (rule_id, device_id, identity, bucket, alert_id) VALUES (?, ?, ?, ?, ?)",
                arguments: [m.ruleID, m.deviceID, identity, bucket, alertID])
            added = added || db.changesCount > 0
        }
        return added
    }

    static func addEvidence(_ db: Database, _ alertID: String, _ evidence: [EvidenceSnapshot]) throws {
        let existing = try Int.fetchOne(db, sql: "SELECT COUNT(*) FROM alert_evidence WHERE alert_id = ?", arguments: [alertID]) ?? 0
        for e in evidence.prefix(max(0, 50 - existing)) where e.json.utf8.count <= 4096 {
            try db.execute(sql: "INSERT OR IGNORE INTO alert_evidence (alert_id, event_id, snapshot) VALUES (?, ?, ?)", arguments: [alertID, e.eventID, e.json])
        }
    }

    /// Cumulative, coalesced cloud revision (DET-EXEC-003, REQ-CLD-019). A
    /// pending message is replaced in place. An in-flight or delivered message is
    /// immutable, so a newer revision is queued separately and rate-limited to
    /// one per 15 minutes after the first notification.
    static func enqueueRevision(_ db: Database, alertID: String, now: Int64) throws {
        guard let a = try Row.fetchOne(db, sql: "SELECT * FROM alerts WHERE alert_id = ?", arguments: [alertID]) else { return }
        let ids = try String.fetchAll(
            db, sql: "SELECT original_event_id FROM alert_occurrences WHERE alert_id = ? ORDER BY occurred_at DESC LIMIT 10", arguments: [alertID])
        let identities = try String.fetchAll(
            db, sql: "SELECT DISTINCT identity FROM alert_ioc_aliases WHERE alert_id = ? ORDER BY identity LIMIT 8", arguments: [alertID])
        let primary: String? = a["primary_identity"]
        var alert: [String: JSONValue] = [
            "alert_id": .string(alertID),
            "rule_id": .string(a["rule_id"]),
            "rule_version": .int(a["rule_version"]),
            "severity": .string(a["severity"]),
            "confidence": .string(a["confidence"]),
            "first_seen_at": .string(UTCTimestamp.format(micros: a["first_seen_at"])),
            "last_seen_at": .string(UTCTimestamp.format(micros: a["last_seen_at"])),
            "count": .int(a["occurrence_count"]),
            "summary": .string(a["summary"]),
            "source_revision": .int(a["revision"]),
            "evidence": .object([
                "recent_event_ids": .array(ids.map(JSONValue.string)),
                "identities": .array(identities.map(JSONValue.string)),
                "scope": "redacted_excerpt_full_evidence_remains_local",
            ]),
        ]
        if let primary, typedIOCPrefixes.contains(where: primary.hasPrefix) { alert["ioc"] = .string(primary) }
        // The executable involved (process or persistence item), so the console can
        // contain it by hash. A content hash only; no path or user data.
        // Read from the match's own evidence snapshot: rules run before the event row is stored.
        if let payload = try String.fetchOne(db, sql: "SELECT snapshot FROM alert_evidence WHERE alert_id = ? ORDER BY rowid DESC LIMIT 1",
                                             arguments: [alertID]),
            let ev = try? StrictJSON.parse(Data(payload.utf8)),
            let sha = (ev.resolve("process.sha256") ?? ev.resolve("persistence.executable_sha256") ?? ev.resolve("target.sha256"))?.stringValue,
            sha.utf8.count == 64, sha.utf8.allSatisfy({ (0x30...0x39).contains($0) || (0x61...0x66).contains($0) })
        {
            alert["target_sha256"] = .string(sha)
        }
        let json = JSONValue.object(alert)
        let payload = json.canonicalString
        let digest = Digests.sha256Hex(json.canonicalData())
        let rev: Int = a["revision"]

        if let pendingID = try String.fetchOne(
            db, sql: "SELECT message_id FROM outbox WHERE alert_id = ? AND state = 'pending' LIMIT 1", arguments: [alertID])
        {
            try db.execute(
                sql: "UPDATE outbox SET payload = ?, payload_digest = ?, revision = ?, bytes = ? WHERE message_id = ?",
                arguments: [payload, digest, rev, payload.utf8.count, pendingID])
            return
        }
        let outstanding = try Int64.fetchOne(db, sql: "SELECT COALESCE(SUM(bytes), 0) FROM outbox WHERE state IN ('pending', 'inflight', 'failed')") ?? 0
        if outstanding + Int64(payload.utf8.count) > maxOutboxBytes {
            // Admission suspended: local detection continues; surface a prominent warning (REQ-EPT-029).
            try bumpCounter(db, "outbox_admission_suspended", now: now)
            return
        }
        let lastSent = try Int64.fetchOne(
            db, sql: "SELECT MAX(created_at) FROM outbox WHERE alert_id = ? AND state IN ('inflight', 'delivered')", arguments: [alertID])
        let next = lastSent.map { max(now, $0 + revisionInterval) } ?? now
        try db.execute(
            sql: """
                INSERT INTO outbox (message_id, kind, alert_id, revision, state, payload, payload_digest, attempts, next_attempt_at, created_at, bytes)
                VALUES (?, 'alert', ?, ?, 'pending', ?, ?, 0, ?, ?, ?)
                """, arguments: [UUID().uuidString.lowercased(), alertID, rev, payload, digest, next, now, payload.utf8.count])
    }

    static func bumpCounter(_ db: Database, _ name: String, now: Int64) throws {
        let period = floorDiv(now, 3_600_000_000)
        try db.execute(
            sql: "INSERT INTO health_counters (period, name, value) VALUES (?, ?, 1) ON CONFLICT(period, name) DO UPDATE SET value = value + 1",
            arguments: [period, name])
    }

    static func floorDiv(_ a: Int64, _ b: Int64) -> Int64 {
        let q = a / b
        return (a % b != 0 && (a < 0) != (b < 0)) ? q - 1 : q
    }

    public func alert(_ id: String) throws -> StoredAlert? {
        try writer.read { db in
            guard let r = try Row.fetchOne(db, sql: "SELECT * FROM alerts WHERE alert_id = ?", arguments: [id]) else { return nil }
            return StoredAlert(
                alertID: r["alert_id"], ruleID: r["rule_id"], ruleVersion: r["rule_version"],
                severity: Severity(rawValue: r["severity"]) ?? .informational, confidence: Confidence(rawValue: r["confidence"]) ?? .low,
                status: AlertStatus(rawValue: r["status"]) ?? .open, firstSeenMicros: r["first_seen_at"], lastSeenMicros: r["last_seen_at"],
                occurrenceCount: r["occurrence_count"], summary: r["summary"], fingerprint: r["fingerprint"], revision: r["revision"])
        }
    }

    public func aliases(alertID: String) throws -> [String] {
        try writer.read { try String.fetchAll($0, sql: "SELECT DISTINCT identity FROM alert_ioc_aliases WHERE alert_id = ?", arguments: [alertID]) }
    }

    public func relatedAlerts(_ alertID: String) throws -> [String] {
        try writer.read { try String.fetchAll($0, sql: "SELECT related_alert_id FROM alert_relations WHERE alert_id = ?", arguments: [alertID]) }
    }

    public func setStatus(_ alertID: String, to next: AlertStatus, reason: String?, nowMicros: Int64? = nil) throws {
        try writer.write { db in
            guard let raw = try String.fetchOne(db, sql: "SELECT status FROM alerts WHERE alert_id = ?", arguments: [alertID]),
                let current = AlertStatus(rawValue: raw)
            else { throw StoreError.notFound }
            guard current.canTransition(to: next) else { throw StoreError.invalidTransition("\(current.rawValue)->\(next.rawValue)") }
            if current.requiresReason(to: next), (reason ?? "").trimmingCharacters(in: .whitespaces).isEmpty { throw StoreError.reasonRequired }
            let now = nowMicros ?? UTCTimestamp.micros(Date())
            try db.execute(
                sql: "UPDATE alerts SET status = ?, status_reason = ?, updated_at = ? WHERE alert_id = ?",
                arguments: [next.rawValue, reason.map { String($0.prefix(512)) }, now, alertID])
            try db.execute(sql: "INSERT INTO audit (action, detail, actor, at) VALUES ('alert.status', ?, 'local_user', ?)", arguments: ["\(alertID) \(raw)->\(next.rawValue)", now])
        }
    }

    // MARK: Outbox

    public func outboxMessages(state: OutboxMessage.State) throws -> [OutboxMessage] {
        try writer.read { db in
            try Row.fetchAll(db, sql: "SELECT * FROM outbox WHERE state = ? ORDER BY created_at", arguments: [state.rawValue]).map(Self.message)
        }
    }

    static func message(_ r: Row) -> OutboxMessage {
        OutboxMessage(
            messageID: r["message_id"], kind: r["kind"], alertID: r["alert_id"], revision: r["revision"],
            state: OutboxMessage.State(rawValue: r["state"]) ?? .failed, payload: r["payload"], payloadDigest: r["payload_digest"],
            attempts: r["attempts"], nextAttemptMicros: r["next_attempt_at"])
    }

    /// Marks due pending messages in flight. Their payload is now immutable.
    public func claimOutbox(limit: Int, nowMicros: Int64) throws -> [OutboxMessage] {
        try writer.write { db in
            let rows = try Row.fetchAll(
                db, sql: "SELECT * FROM outbox WHERE state = 'pending' AND next_attempt_at <= ? ORDER BY created_at LIMIT ?",
                arguments: [nowMicros, max(1, min(limit, 25))])
            for r in rows {
                try db.execute(sql: "UPDATE outbox SET state = 'inflight', attempts = attempts + 1 WHERE message_id = ?", arguments: [r["message_id"] as String])
            }
            return try rows.map { r in
                let id: String = r["message_id"]
                return Self.message(try Row.fetchOne(db, sql: "SELECT * FROM outbox WHERE message_id = ?", arguments: [id])!)
            }
        }
    }

    public enum DeliveryResult: Sendable, Equatable {
        case delivered
        case retry(atMicros: Int64, error: String)
        case permanentFailure(String)
    }

    /// Marked delivered only after an explicit durable receipt (REQ-CLD-019).
    public func completeOutbox(_ messageID: String, _ result: DeliveryResult) throws {
        try writer.write { db in
            switch result {
            case .delivered:
                try db.execute(sql: "UPDATE outbox SET state = 'delivered', last_error = NULL WHERE message_id = ? AND state = 'inflight'", arguments: [messageID])
            case let .retry(at, error):
                try db.execute(
                    sql: "UPDATE outbox SET state = 'pending', next_attempt_at = ?, last_error = ? WHERE message_id = ? AND state = 'inflight'",
                    arguments: [at, String(error.prefix(256)), messageID])
            case let .permanentFailure(error):
                try db.execute(sql: "UPDATE outbox SET state = 'failed', last_error = ? WHERE message_id = ? AND state = 'inflight'", arguments: [String(error.prefix(256)), messageID])
            }
        }
    }

    /// After a crash, in-flight messages return to pending with the same ID and
    /// payload, so a retry is idempotent on the server (REQ-CLD-018).
    public func recoverInflight() throws {
        try writer.write { try $0.execute(sql: "UPDATE outbox SET state = 'pending' WHERE state = 'inflight'") }
    }

    public func counter(_ name: String) throws -> Int {
        try writer.read { try Int.fetchOne($0, sql: "SELECT COALESCE(SUM(value), 0) FROM health_counters WHERE name = ?", arguments: [name]) ?? 0 }
    }
}
