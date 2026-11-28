"""Index alerts by executable hash, for 'seen on other devices' in investigations."""

from pyloquent import Migration


class IndexAlertTarget(Migration):
    async def up(self, schema):
        def alerts(t):
            t.index(["target_sha256", "cloud_created_at"])

        await schema.table("alerts", alerts)

    async def down(self, schema):
        pass
