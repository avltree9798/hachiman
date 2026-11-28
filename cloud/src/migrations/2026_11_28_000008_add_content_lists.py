"""Lists the console distributes to devices: ad-blocking rule lists (uploaded by an
admin, stored in chunks, signed on publish) and malicious hosts (collected from
abuse.ch by the cron job, served to devices in signed pages)."""

from pyloquent import Migration


class AddContentLists(Migration):
    async def up(self, schema):
        def lists(t):
            t.string("id", 36).primary().nullable(False)
            t.string("name", 32).nullable(False)
            t.integer("version").nullable(False)
            t.string("status", 16).nullable(False)  # draft | published | superseded
            t.integer("size").nullable(False)
            t.integer("chunk_count").nullable(False)
            t.integer("rule_count").nullable(False)
            t.string("created_by", 36).nullable(False)
            t.string("created_at", 32).nullable(False)
            t.string("published_at", 32)
            t.text("manifest_json")
            t.unique(["name", "version"])
            t.index(["name", "status"])

        await schema.create("content_lists", lists)

        def chunks(t):
            t.string("list_id", 36).nullable(False)
            t.integer("idx").nullable(False)
            t.integer("size").nullable(False)
            t.string("sha256", 64).nullable(False)
            t.text("data").nullable(False)  # base64
            t.primary(["list_id", "idx"])

        await schema.create("content_list_chunks", chunks)

        def hosts(t):
            t.string("host", 253).primary().nullable(False)
            t.string("first_seen", 32).nullable(False)
            t.string("last_seen", 32).nullable(False)
            t.index("last_seen")

        await schema.create("threat_hosts", hosts)

        def feed(t):
            t.string("id", 32).primary().nullable(False)
            t.string("last_run_at", 32)
            t.string("last_success_at", 32)
            t.string("last_error", 64)
            t.integer("last_added")

        await schema.create("threat_feed_state", feed)

    async def down(self, schema):
        for name in ("content_list_chunks", "content_lists", "threat_hosts", "threat_feed_state"):
            await schema.drop_if_exists(name)
