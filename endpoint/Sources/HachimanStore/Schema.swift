import Foundation
import GRDB

/// Versioned local schema (REQ-EPT-027, section 4.5 table). Foreign keys on,
/// WAL in production. Migrations are append-only.
enum Schema {
    static func migrator() -> DatabaseMigrator {
        var m = DatabaseMigrator()
        m.registerMigration("v1") { db in
            try db.create(table: "events") { t in
                t.primaryKey("event_id", .text)
                t.column("occurred_at", .integer).notNull()
                t.column("observed_at", .integer).notNull()
                t.column("kind", .text).notNull()
                t.column("process_instance_id", .text)
                t.column("priority", .integer).notNull().defaults(to: 0)  // 0 raw/low, 1 alert-referenced
                t.column("payload", .text).notNull()
                t.column("bytes", .integer).notNull()
            }
            try db.create(index: "events_time", on: "events", columns: ["occurred_at"])
            try db.create(index: "events_kind_time", on: "events", columns: ["kind", "occurred_at"])
            try db.create(index: "events_process_time", on: "events", columns: ["process_instance_id", "occurred_at"])
            try db.create(index: "events_priority_time", on: "events", columns: ["priority", "occurred_at"])

            try db.create(table: "processes") { t in
                t.primaryKey("process_instance_id", .text)
                t.column("parent_instance_id", .text)
                t.column("pid", .integer).notNull()
                t.column("pid_version", .integer)
                t.column("start_time", .integer)
                t.column("executable_path", .text)
                t.column("cdhash", .text)
                t.column("sha256", .text)
                t.column("signing_id", .text)
                t.column("team_id", .text)
                t.column("first_seen", .integer).notNull()
                t.column("last_seen", .integer).notNull()
            }
            try db.create(index: "processes_parent", on: "processes", columns: ["parent_instance_id"])
            try db.create(index: "processes_exe", on: "processes", columns: ["executable_path"])

            try db.create(table: "alerts") { t in
                t.primaryKey("alert_id", .text)
                t.column("rule_id", .text).notNull()
                t.column("rule_version", .integer).notNull()
                t.column("device_id", .text).notNull()
                t.column("severity", .text).notNull()
                t.column("confidence", .text).notNull()
                t.column("status", .text).notNull()
                t.column("status_reason", .text)
                t.column("first_seen_at", .integer).notNull()
                t.column("last_seen_at", .integer).notNull()
                t.column("occurrence_count", .integer).notNull()
                t.column("summary", .text).notNull()
                t.column("fingerprint", .text).notNull().unique()
                t.column("primary_identity", .text)
                t.column("revision", .integer).notNull()
                t.column("coverage", .text)
                t.column("created_at", .integer).notNull()
                t.column("created_seq", .integer).notNull()
                t.column("updated_at", .integer).notNull()
            }
            try db.create(index: "alerts_status_time", on: "alerts", columns: ["status", "last_seen_at"])
            try db.create(index: "alerts_rule_time", on: "alerts", columns: ["rule_id", "last_seen_at"])
            try db.create(index: "alerts_severity_time", on: "alerts", columns: ["severity", "last_seen_at"])

            try db.create(table: "alert_evidence") { t in
                t.column("alert_id", .text).notNull().references("alerts", onDelete: .cascade)
                t.column("event_id", .text).notNull()
                t.column("snapshot", .text).notNull()
                t.uniqueKey(["alert_id", "event_id"])
            }
            try db.create(table: "alert_occurrences") { t in
                t.column("rule_id", .text).notNull()
                t.column("device_id", .text).notNull()
                t.column("original_event_id", .text).notNull()
                t.column("alert_id", .text).notNull().references("alerts", onDelete: .cascade)
                t.column("occurred_at", .integer).notNull()
                t.uniqueKey(["rule_id", "device_id", "original_event_id"])
            }
            try db.create(index: "occurrences_alert", on: "alert_occurrences", columns: ["alert_id"])
            try db.create(table: "alert_ioc_aliases") { t in
                t.column("rule_id", .text).notNull()
                t.column("device_id", .text).notNull()
                t.column("identity", .text).notNull()
                t.column("bucket", .integer).notNull()
                t.column("alert_id", .text).notNull().references("alerts", onDelete: .cascade)
                t.uniqueKey(["rule_id", "device_id", "identity", "bucket"])
            }
            try db.create(index: "aliases_alert", on: "alert_ioc_aliases", columns: ["alert_id"])
            try db.create(table: "alert_relations") { t in
                t.column("alert_id", .text).notNull().references("alerts", onDelete: .cascade)
                t.column("related_alert_id", .text).notNull().references("alerts", onDelete: .cascade)
                t.uniqueKey(["alert_id", "related_alert_id"])
            }
            try db.create(table: "source_checkpoints") { t in
                t.column("source", .text).notNull()
                t.column("session_id", .text).notNull()
                t.column("last_sequence", .integer).notNull()
                t.column("gaps", .integer).notNull().defaults(to: 0)
                t.column("updated_at", .integer).notNull()
                t.primaryKey(["source", "session_id"])
            }
            try db.create(table: "policy_state") { t in
                t.primaryKey("channel_scope", .text)
                t.column("chain_state", .blob).notNull()
                t.column("active_bundle", .blob)
                t.column("active_manifest_digest", .text)
                t.column("activated_at", .integer)
            }
            try db.create(table: "outbox") { t in
                t.primaryKey("message_id", .text)
                t.column("kind", .text).notNull()
                t.column("alert_id", .text)
                t.column("revision", .integer).notNull()
                t.column("state", .text).notNull()
                t.column("payload", .text).notNull()
                t.column("payload_digest", .text).notNull()
                t.column("attempts", .integer).notNull().defaults(to: 0)
                t.column("next_attempt_at", .integer).notNull()
                t.column("last_error", .text)
                t.column("created_at", .integer).notNull()
                t.column("bytes", .integer).notNull()
            }
            try db.create(index: "outbox_state_next", on: "outbox", columns: ["state", "next_attempt_at"])
            try db.create(index: "outbox_alert_state", on: "outbox", columns: ["alert_id", "state"])
            try db.create(table: "health_counters") { t in
                t.column("period", .integer).notNull()
                t.column("name", .text).notNull()
                t.column("value", .integer).notNull()
                t.primaryKey(["period", "name"])
            }
            try db.create(table: "suppressions") { t in
                t.primaryKey("id", .text)
                t.column("rule_id", .text).notNull()
                t.column("signing_id", .text)
                t.column("path", .text)
                t.column("reason", .text).notNull()
                t.column("expires_at", .integer).notNull()
                t.column("created_at", .integer).notNull()
                t.column("created_by", .text).notNull()
            }
            try db.create(table: "audit") { t in
                t.autoIncrementedPrimaryKey("id")
                t.column("action", .text).notNull()
                t.column("detail", .text)
                t.column("actor", .text).notNull()
                t.column("at", .integer).notNull()
            }
            try db.create(table: "settings") { t in
                t.primaryKey("key", .text)
                t.column("value", .text).notNull()
                t.column("version", .integer).notNull()
            }
        }
        m.registerMigration("v2_seen_executables") { db in
            try db.create(table: "seen_executables") { t in
                t.primaryKey("identity", .text)
                t.column("first_seen", .integer).notNull()
            }
        }
        m.registerMigration("v3_response_actions") { db in
            // One row per signed console command this device accepted for processing.
            // Inserted before execution, so a crash can never run a command twice.
            try db.create(table: "response_actions") { t in
                t.primaryKey("command_id", .text)
                t.column("action", .text).notNull()
                t.column("received_at", .integer).notNull()
                t.column("not_after", .integer).notNull()
                t.column("outcome", .text)
                t.column("detail", .text)
            }
        }
        return m
    }
}
