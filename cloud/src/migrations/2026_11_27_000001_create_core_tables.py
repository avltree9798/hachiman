"""Core schema (spec section 6.3), managed by Pyloquent migrations (REQ-CLD-002).

Pyloquent columns default to NULLABLE, so every required column calls
`.nullable(False)` explicitly. Timestamps are canonical UTC strings
(`YYYY-MM-DDTHH:MM:SS.ffffffZ`), so they sort lexicographically.
"""

from pyloquent import Migration


def req(col):
    return col.nullable(False)


def pk(t, name="id"):
    return t.string(name, 36).primary().nullable(False)


class CreateCoreTables(Migration):
    async def up(self, schema):
        def memberships(t):
            pk(t)
            req(t.string("oidc_subject", 255))
            t.string("email", 320)
            req(t.string("role", 16))
            req(t.boolean("enabled"))
            req(t.string("created_at", 32))
            t.unique("oidc_subject")

        def devices(t):
            pk(t)
            t.string("label", 128)
            req(t.string("platform", 8))
            t.string("os_version", 64)
            t.string("agent_version", 32)
            req(t.string("status", 16))
            t.string("last_seen_at", 32)  # server receipt time (REQ-CLD-026)
            t.text("coverage_json")
            t.text("posture_json")
            t.string("policy_version", 64)
            t.string("protection_status", 16)
            t.string("protection_reason", 64)
            t.string("fda_state", 16)
            t.string("fda_reported_verified_at", 32)
            t.string("fda_valid_until", 32)  # server-computed, capped 300 s from receipt
            t.string("connectivity", 16)
            t.string("sensor_session", 64)
            req(t.string("created_at", 32))
            t.index("last_seen_at")
            t.index(["status", "last_seen_at"])

        def enrolment_tokens(t):
            pk(t)
            req(t.string("token_hash", 64))
            req(t.string("expires_at", 32))
            t.string("consumed_at", 32)
            t.string("device_id", 36)
            req(t.string("creator_id", 36))
            t.string("label", 128)
            req(t.string("created_at", 32))
            t.unique("token_hash")

        def enrolment_consumptions(t):
            # Single-use guard: the PK insert makes a concurrent replay fail its whole batch.
            t.string("token_id", 36).primary().nullable(False)
            req(t.string("device_id", 36))
            req(t.string("consumed_at", 32))

        def device_credentials(t):
            pk(t)
            req(t.string("device_id", 36))
            req(t.string("token_hash", 64))
            req(t.string("expires_at", 32))
            t.string("revoked_at", 32)
            req(t.string("created_at", 32))
            t.unique("token_hash")
            t.index("device_id")
            t.foreign("device_id").references("id").on("devices")

        def alerts(t):
            pk(t)
            req(t.string("device_id", 36))
            req(t.string("platform", 8))
            req(t.string("rule_id", 32))
            req(t.integer("rule_version"))
            req(t.string("reported_severity", 16))
            req(t.string("confidence", 8))
            req(t.string("first_seen_at", 32))
            req(t.string("last_seen_at", 32))
            req(t.integer("count"))
            req(t.string("status", 16))
            t.string("status_reason", 512)
            req(t.integer("version"))
            req(t.string("summary", 512))
            req(t.text("evidence_json"))
            t.string("ioc", 80)
            req(t.integer("source_revision"))
            req(t.string("cloud_created_at", 32))
            req(t.string("cloud_created_day", 10))
            req(t.string("updated_at", 32))
            t.index(["cloud_created_at", "platform", "reported_severity"])
            t.index(["status", "cloud_created_at"])
            t.index(["device_id", "cloud_created_at"])
            t.index(["status", "reported_severity", "cloud_created_at"])
            t.index(["cloud_created_day", "platform", "reported_severity"])
            t.index(["ioc", "cloud_created_at"])
            t.foreign("device_id").references("id").on("devices")

        def incidents(t):
            pk(t)
            req(t.string("fingerprint", 128))
            req(t.string("correlation_rule_id", 32))
            req(t.integer("correlation_rule_version"))
            req(t.string("first_seen_at", 32))
            req(t.string("last_seen_at", 32))
            req(t.string("severity", 16))
            req(t.string("status", 16))
            req(t.integer("version"))
            req(t.string("summary", 512))
            req(t.string("explanation", 1024))
            req(t.string("confidence", 8))
            req(t.string("platforms", 32))
            req(t.string("created_at", 32))
            t.unique("fingerprint")
            t.index(["status", "last_seen_at"])

        def incident_alerts(t):
            req(t.string("incident_id", 36))
            req(t.string("alert_id", 36))
            req(t.string("device_id", 36))
            req(t.string("created_at", 32))
            t.unique(["incident_id", "alert_id"])
            t.index("alert_id")
            t.foreign("incident_id").references("id").on("incidents").cascade_on_delete()
            t.foreign("alert_id").references("id").on("alerts").cascade_on_delete()

        def alert_notes(t):
            pk(t)
            req(t.string("alert_id", 36))
            req(t.string("author_id", 36))
            req(t.text("text"))
            req(t.string("created_at", 32))
            t.index(["alert_id", "created_at"])
            t.foreign("alert_id").references("id").on("alerts").cascade_on_delete()
            t.foreign("author_id").references("id").on("memberships")

        def policies(t):
            pk(t)
            req(t.string("scope", 128))
            req(t.integer("epoch"))
            req(t.integer("version"))
            req(t.text("manifest_json"))  # signed envelope (base64 payload + signature)
            req(t.text("signature"))
            req(t.string("digest", 64))
            t.string("predecessor_digest", 64)
            req(t.text("content_b64"))
            req(t.string("created_at", 32))
            req(t.string("state", 16))
            t.unique(["scope", "epoch", "version"])

        def policy_epoch_transitions(t):
            req(t.string("scope", 128))
            req(t.integer("epoch"))
            req(t.text("envelope"))
            req(t.string("digest", 64))
            req(t.string("initial_manifest_digest", 64))
            req(t.string("created_at", 32))
            t.unique(["scope", "epoch"])

        def overview_daily(t):
            req(t.string("day", 10))
            req(t.string("platform", 8))
            req(t.string("reported_severity", 16))
            req(t.integer("alert_count"))
            req(t.integer("generation"))
            t.unique(["day", "platform", "reported_severity"])

        def overview_day_state(t):
            t.string("day", 10).primary().nullable(False)
            req(t.integer("generation"))
            t.string("completed_at", 32)
            req(t.boolean("dirty"))

        def audit_log(t):
            pk(t)
            req(t.string("actor_type", 16))
            req(t.string("actor_id", 64))
            req(t.string("action", 64))
            t.string("target_id", 64)
            req(t.string("outcome", 16))
            req(t.string("request_id", 64))
            t.string("detail", 512)
            req(t.string("created_at", 32))
            t.index("created_at")

        def ingest_receipts(t):
            req(t.string("device_id", 36))
            req(t.string("message_id", 36))
            req(t.string("payload_digest", 64))
            t.string("alert_id", 36)
            req(t.string("received_at", 32))
            t.unique(["device_id", "message_id"])
            t.index("received_at")

        def device_admission(t):
            req(t.string("device_id", 36))
            req(t.string("window_start", 32))
            req(t.integer("requests"))
            t.unique(["device_id", "window_start"])
            t.index("window_start")

        def job_cursors(t):
            t.string("job", 64).primary().nullable(False)
            t.string("cursor", 128)
            req(t.string("updated_at", 32))
            t.string("last_error", 256)

        # Parents first: SQLite/D1 foreign keys are declared inline.
        for name, fn in [
            ("memberships", memberships),
            ("devices", devices),
            ("enrolment_tokens", enrolment_tokens),
            ("enrolment_consumptions", enrolment_consumptions),
            ("device_credentials", device_credentials),
            ("alerts", alerts),
            ("incidents", incidents),
            ("incident_alerts", incident_alerts),
            ("alert_notes", alert_notes),
            ("policies", policies),
            ("policy_epoch_transitions", policy_epoch_transitions),
            ("overview_daily", overview_daily),
            ("overview_day_state", overview_day_state),
            ("audit_log", audit_log),
            ("ingest_receipts", ingest_receipts),
            ("device_admission", device_admission),
            ("job_cursors", job_cursors),
        ]:
            await schema.create(name, fn)

    async def down(self, schema):
        for name in [
            "job_cursors",
            "device_admission",
            "ingest_receipts",
            "audit_log",
            "overview_day_state",
            "overview_daily",
            "policy_epoch_transitions",
            "policies",
            "alert_notes",
            "incident_alerts",
            "incidents",
            "alerts",
            "device_credentials",
            "enrolment_consumptions",
            "enrolment_tokens",
            "devices",
            "memberships",
        ]:
            await schema.drop_if_exists(name)
