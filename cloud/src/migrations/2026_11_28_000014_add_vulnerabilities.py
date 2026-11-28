"""Installed software per Mac (from the daily collect_software action) and cached
NVD lookups of known-exploited vulnerabilities (CISA KEV) per product version."""

from pyloquent import Migration


class AddVulnerabilities(Migration):
    async def up(self, schema):
        def software(t):
            t.string("device_id", 36).nullable(False)
            t.string("bundle_id", 255).nullable(False)
            t.string("name", 128)
            t.string("version", 64)
            t.string("updated_at", 32).nullable(False)
            t.primary(["device_id", "bundle_id"])
            t.index("bundle_id")

        await schema.create("device_software", software)

        def lookups(t):
            t.string("cpe", 255).primary().nullable(False)
            t.string("checked_at", 32).nullable(False)
            t.text("cves_json").nullable(False)  # [{"id", "name", "added", "due"}], KEV-listed only
            t.string("last_error", 64)

        await schema.create("vuln_lookups", lookups)

        def requests(t):
            t.string("device_id", 36).primary().nullable(False)
            t.string("requested_at", 32).nullable(False)

        await schema.create("software_requests", requests)

    async def down(self, schema):
        for name in ("device_software", "vuln_lookups", "software_requests"):
            await schema.drop_if_exists(name)
