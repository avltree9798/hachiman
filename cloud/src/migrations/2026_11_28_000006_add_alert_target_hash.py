"""SHA-256 of the executable an alert is about (process or persistence item), so the
console can contain it by hash. A content hash only; no path or user data."""

from pyloquent import Migration


class AddAlertTargetHash(Migration):
    async def up(self, schema):
        def alerts(t):
            t.string("target_sha256", 64)

        await schema.table("alerts", alerts)

    async def down(self, schema):
        pass
