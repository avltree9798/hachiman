"""Mac agent self-update: registered releases (GitHub release assets) and the
deployment's automatic-update setting."""

from pyloquent import Migration


class AddAgentReleases(Migration):
    async def up(self, schema):
        def releases(t):
            t.string("version", 16).primary().nullable(False)
            t.string("url", 512).nullable(False)
            t.string("sha256", 64).nullable(False)
            t.integer("size").nullable(False)
            t.string("created_by", 36).nullable(False)
            t.string("created_at", 32).nullable(False)

        await schema.create("agent_releases", releases)

        def config(t):
            t.string("id", 16).primary().nullable(False)
            t.integer("auto_update").nullable(False)
            t.string("target_version", 16)
            t.string("updated_by", 36)
            t.string("updated_at", 32)

        await schema.create("agent_update_config", config)

    async def down(self, schema):
        await schema.drop_if_exists("agent_releases")
        await schema.drop_if_exists("agent_update_config")
