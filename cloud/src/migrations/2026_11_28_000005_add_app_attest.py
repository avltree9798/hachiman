"""iOS App Attest: the device's attested key, single-use challenges, and the
integrity state the console derives from them."""

from pyloquent import Migration


class AddAppAttest(Migration):
    async def up(self, schema):
        def keys(t):
            t.string("device_id", 36).primary().nullable(False)
            t.string("key_id", 64).nullable(False)
            t.text("public_key").nullable(False)  # base64 uncompressed P-256 point
            t.integer("counter").nullable(False)
            t.string("environment", 16).nullable(False)
            t.string("attested_at", 32).nullable(False)
            t.string("last_assertion_at", 32)

        await schema.create("attest_keys", keys)

        def challenges(t):
            t.string("device_id", 36).primary().nullable(False)  # one outstanding challenge per device
            t.string("challenge_hash", 64).nullable(False)
            t.string("expires_at", 32).nullable(False)

        await schema.create("attest_challenges", challenges)

        def devices(t):
            t.string("integrity_state", 16)  # verified | unverified | failed (null: not assessed)
            t.string("integrity_reason", 32)

        await schema.table("devices", devices)

    async def down(self, schema):
        await schema.drop_if_exists("attest_challenges")
        await schema.drop_if_exists("attest_keys")
