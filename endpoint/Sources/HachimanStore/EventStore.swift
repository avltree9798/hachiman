import Foundation
import GRDB
import HachimanDomain

extension LocalStore {
    /// Idempotent on event_id: replays and IPC retries never duplicate (NFR-04).
    @discardableResult
    public func insertEvent(id: String, occurredAt: Int64, observedAt: Int64, kind: String, processInstanceID: String?, payload: JSONValue, priority: Int) throws -> Bool {
        let text = payload.canonicalString
        return try writer.write { db in
            try db.execute(
                sql: """
                    INSERT OR IGNORE INTO events (event_id, occurred_at, observed_at, kind, process_instance_id, priority, payload, bytes)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """, arguments: [id, occurredAt, observedAt, kind, processInstanceID, priority, text, text.utf8.count])
            return db.changesCount > 0
        }
    }

    public func updateEventPayload(id: String, payload: JSONValue, priority: Int? = nil) throws {
        let text = payload.canonicalString
        try writer.write { db in
            try db.execute(
                sql: "UPDATE events SET payload = ?, bytes = ?, priority = MAX(priority, ?) WHERE event_id = ?",
                arguments: [text, text.utf8.count, priority ?? 0, id])
        }
    }

    public func eventPayload(id: String) throws -> JSONValue? {
        try writer.read { db in
            guard let text = try String.fetchOne(db, sql: "SELECT payload FROM events WHERE event_id = ?", arguments: [id]) else { return nil }
            return try? StrictJSON.parse(Data(text.utf8))
        }
    }

    /// First-seen bookkeeping for "newly observed" (EXEC-002, DEV-002/003). Returns true the first time.
    public func markExecutableSeen(_ identity: String, atMicros: Int64) throws -> Bool {
        try writer.write { db in
            try db.execute(sql: "INSERT OR IGNORE INTO seen_executables (identity, first_seen) VALUES (?, ?)", arguments: [identity, atMicros])
            return db.changesCount > 0
        }
    }

    public func incrementCounter(_ name: String, by n: Int = 1, nowMicros: Int64) throws {
        guard n > 0 else { return }
        try writer.write { db in
            let period = LocalStore.floorDiv(nowMicros, 3_600_000_000)
            try db.execute(
                sql: "INSERT INTO health_counters (period, name, value) VALUES (?, ?, ?) ON CONFLICT(period, name) DO UPDATE SET value = value + excluded.value",
                arguments: [period, name, n])
        }
    }

    public func saveCheckpoint(source: String, session: String, lastSequence: UInt64, gaps: UInt64, nowMicros: Int64) throws {
        try writer.write { db in
            try db.execute(
                sql: """
                    INSERT INTO source_checkpoints (source, session_id, last_sequence, gaps, updated_at) VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(source, session_id) DO UPDATE SET last_sequence = excluded.last_sequence, gaps = excluded.gaps, updated_at = excluded.updated_at
                    """, arguments: [source, session, Int64(clamping: lastSequence), Int64(clamping: gaps), nowMicros])
        }
    }

    /// Raw-event retention (REQ-EPT-028/029): age and byte caps. Oldest
    /// low-priority events go first; alert-referenced events are evicted only
    /// once no low-priority events are left. Returns the number evicted (reported as loss).
    @discardableResult
    public func enforceEventRetention(maxBytes: Int64, maxAgeMicros: Int64, nowMicros: Int64, batch: Int = 1000) throws -> Int {
        try writer.write { db in
            var evicted = 0
            try db.execute(sql: "DELETE FROM events WHERE occurred_at < ? AND priority = 0", arguments: [nowMicros - maxAgeMicros])
            evicted += db.changesCount
            for priority in [0, 1] {
                while (try Int64.fetchOne(db, sql: "SELECT COALESCE(SUM(bytes), 0) FROM events") ?? 0) > maxBytes {
                    try db.execute(
                        sql: "DELETE FROM events WHERE event_id IN (SELECT event_id FROM events WHERE priority = ? ORDER BY occurred_at LIMIT ?)",
                        arguments: [priority, batch])
                    if db.changesCount == 0 { break }
                    evicted += db.changesCount
                }
            }
            if evicted > 0 {
                try db.execute(
                    sql: "INSERT INTO health_counters (period, name, value) VALUES (?, 'events_evicted', ?) ON CONFLICT(period, name) DO UPDATE SET value = value + excluded.value",
                    arguments: [LocalStore.floorDiv(nowMicros, 3_600_000_000), evicted])
            }
            return evicted
        }
    }

    /// Typed local settings (never secrets; REQ-EPT-027).
    public func setting(_ key: String) throws -> String? {
        try writer.read { try String.fetchOne($0, sql: "SELECT value FROM settings WHERE key = ?", arguments: [key]) }
    }

    public func setSetting(_ key: String, _ value: String?) throws {
        try writer.write { db in
            if let value {
                try db.execute(
                    sql: "INSERT INTO settings (key, value, version) VALUES (?, ?, 1) ON CONFLICT(key) DO UPDATE SET value = excluded.value, version = version + 1",
                    arguments: [key, value])
            } else {
                try db.execute(sql: "DELETE FROM settings WHERE key = ?", arguments: [key])
            }
        }
    }

    public func eventCount() throws -> Int { try writer.read { try Int.fetchOne($0, sql: "SELECT COUNT(*) FROM events") ?? 0 } }

    public func alertCount() throws -> Int { try writer.read { try Int.fetchOne($0, sql: "SELECT COUNT(*) FROM alerts") ?? 0 } }

    // MARK: Response actions (replay protection + local record)

    public func commandSeen(_ commandID: String) throws -> Bool {
        try writer.read { try Bool.fetchOne($0, sql: "SELECT 1 FROM response_actions WHERE command_id = ?", arguments: [commandID]) ?? false }
    }

    /// Claims a command for execution. Returns false if it was already claimed
    /// (replay), so exactly one caller ever executes a given command ID.
    public func claimCommand(_ commandID: String, action: String, notAfterMicros: Int64, nowMicros: Int64) throws -> Bool {
        try writer.write { db in
            try db.execute(sql: "INSERT OR IGNORE INTO response_actions (command_id, action, received_at, not_after) VALUES (?, ?, ?, ?)",
                           arguments: [commandID, action, nowMicros, notAfterMicros])
            return db.changesCount == 1
        }
    }

    public func completeCommand(_ commandID: String, outcome: String, detail: String?) throws {
        try writer.write { db in
            try db.execute(sql: "UPDATE response_actions SET outcome = ?, detail = ? WHERE command_id = ?",
                           arguments: [outcome, detail.map { String($0.prefix(512)) }, commandID])
        }
    }

    /// Replay records are kept a day past expiry (well beyond any accepted clock skew).
    public func pruneCommands(nowMicros: Int64) throws {
        try writer.write { db in
            try db.execute(sql: "DELETE FROM response_actions WHERE not_after < ?", arguments: [nowMicros - 86_400 * 1_000_000])
        }
    }


    public func eventExists(_ id: String) throws -> Bool {
        try writer.read { try Bool.fetchOne($0, sql: "SELECT 1 FROM events WHERE event_id = ?", arguments: [id]) ?? false }
    }
}
