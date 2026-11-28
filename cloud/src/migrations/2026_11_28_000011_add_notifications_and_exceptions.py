"""Alert delivery (Slack, Discord, signed webhooks for SIEMs) and alert exceptions."""

from pyloquent import Migration


class AddNotificationsAndExceptions(Migration):
    async def up(self, schema):
        def channels(t):
            t.string("id", 36).primary().nullable(False)
            t.string("name", 64).nullable(False)
            t.string("kind", 16).nullable(False)  # slack | discord | webhook
            t.text("url").nullable(False)  # a credential (Slack/Discord URLs embed a token): never returned in full
            t.text("auth_header")  # optional Authorization value for SIEM collectors (never returned)
            t.text("signing_secret")  # webhook only: HMAC key, shown once at creation
            t.string("min_severity", 16).nullable(False)
            t.integer("include_evidence").nullable(False)
            t.integer("enabled").nullable(False)
            t.string("created_by", 36).nullable(False)
            t.string("created_at", 32).nullable(False)
            t.string("last_sent_at", 32)
            t.string("last_status", 64)

        await schema.create("notification_channels", channels)

        def outbox(t):
            t.string("id", 36).primary().nullable(False)
            t.string("channel_id", 36).nullable(False)
            t.string("alert_id", 36).nullable(False)
            t.string("status", 16).nullable(False)  # pending | sent | failed
            t.integer("attempts").nullable(False)
            t.string("next_at", 32).nullable(False)
            t.string("created_at", 32).nullable(False)
            t.string("last_error", 64)
            t.index(["status", "next_at"])

        await schema.create("notification_outbox", outbox)

        def exceptions(t):
            t.string("id", 36).primary().nullable(False)
            t.string("rule_id", 32).nullable(False)  # a rule ID, or "*" for any rule
            t.string("match_type", 16).nullable(False)  # sha256 | signing_id | team_id | path_prefix
            t.string("value", 1024).nullable(False)
            t.string("group_id", 36)  # null: every device
            t.string("reason", 256).nullable(False)
            t.string("expires_at", 32)
            t.string("created_by", 36).nullable(False)
            t.string("created_at", 32).nullable(False)
            t.integer("hits").nullable(False)
            t.string("last_hit_at", 32)

        await schema.create("alert_exceptions", exceptions)

    async def down(self, schema):
        for name in ("notification_outbox", "notification_channels", "alert_exceptions"):
            await schema.drop_if_exists(name)
