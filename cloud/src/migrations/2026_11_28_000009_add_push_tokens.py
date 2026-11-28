"""iOS silent push for on-demand scans: the device's APNs token (sandbox or
production) and the last push the console sent it."""

from pyloquent import Migration


class AddPushTokens(Migration):
    async def up(self, schema):
        def devices(t):
            t.string("push_token", 200)
            t.string("push_env", 16)  # development | production
            t.string("push_token_updated_at", 32)
            t.string("push_last_sent_at", 32)
            t.string("push_last_result", 64)

        await schema.table("devices", devices)

    async def down(self, schema):
        pass
