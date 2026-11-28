import Foundation
import GRDB
import HachimanDomain

extension LocalStore {
    /// Typed, bounded, cursor-paginated alert listing (REQ-DET-013: no arbitrary SQL).
    /// The cursor is "<last_seen_at>_<alert_id>" from the previous page.
    public func listAlerts(status: AlertStatus?, limit: Int, cursor: String?) throws -> ([StoredAlert], String?) {
        let lim = max(1, min(limit, 100))
        var cur: (Int64, String)?
        if let cursor {
            let parts = cursor.split(separator: "_", maxSplits: 1).map(String.init)
            guard parts.count == 2, let t = Int64(parts[0]), parts[1].utf8.count == 36 else { throw StoreError.notFound }
            cur = (t, parts[1])
        }
        return try writer.read { db in
            var sql = "SELECT alert_id FROM alerts WHERE 1 = 1"
            var args: [any DatabaseValueConvertible] = []
            if let status {
                sql += " AND status = ?"
                args.append(status.rawValue)
            }
            if let (t, id) = cur {
                sql += " AND (last_seen_at < ? OR (last_seen_at = ? AND alert_id < ?))"
                args += [t, t, id]
            }
            sql += " ORDER BY last_seen_at DESC, alert_id DESC LIMIT ?"
            args.append(lim + 1)
            let ids = try String.fetchAll(db, sql: sql, arguments: StatementArguments(args))
            let page = try ids.prefix(lim).compactMap { id -> StoredAlert? in
                guard let r = try Row.fetchOne(db, sql: "SELECT * FROM alerts WHERE alert_id = ?", arguments: [id]) else { return nil }
                return StoredAlert(
                    alertID: r["alert_id"], ruleID: r["rule_id"], ruleVersion: r["rule_version"], severity: Severity(rawValue: r["severity"]) ?? .informational,
                    confidence: Confidence(rawValue: r["confidence"]) ?? .low, status: AlertStatus(rawValue: r["status"]) ?? .open,
                    firstSeenMicros: r["first_seen_at"], lastSeenMicros: r["last_seen_at"], occurrenceCount: r["occurrence_count"],
                    summary: r["summary"], fingerprint: r["fingerprint"], revision: r["revision"])
            }
            let next = ids.count > lim ? page.last.map { "\($0.lastSeenMicros)_\($0.alertID)" } : nil
            return (page, next)
        }
    }

    public func deleteAllLocalData() throws {
        try writer.write { db in
            for t in ["alert_evidence", "alert_occurrences", "alert_ioc_aliases", "alert_relations", "alerts", "events", "processes", "outbox", "seen_executables"] {
                try db.execute(sql: "DELETE FROM \(t)")  // fixed table names, never user input
            }
        }
    }
}
