"""Signed response actions (console -> device). The signing key never touches D1;
rows hold the already-signed envelope plus delivery/result state."""

from pyloquent import Migration


class AddDeviceCommands(Migration):
    async def up(self, schema):
        def commands(t):
            t.string("id", 36).primary().nullable(False)
            t.string("device_id", 36).nullable(False)
            t.string("group_id", 36)  # set when issued to a group (fan-out)
            t.string("action", 32).nullable(False)
            t.text("params_json").nullable(False)
            t.string("reason", 256)
            t.string("issued_by", 36).nullable(False)
            t.text("envelope").nullable(False)
            t.string("status", 16).nullable(False)  # pending|delivered|succeeded|failed|rejected|cancelled|expired
            t.string("created_at", 32).nullable(False)
            t.string("not_after", 32).nullable(False)
            t.string("delivered_at", 32)
            t.string("completed_at", 32)
            t.text("result_json")
            t.index(["device_id", "status", "created_at"])
            t.index(["device_id", "created_at"])

        await schema.create("device_commands", commands)

    async def down(self, schema):
        await schema.drop_if_exists("device_commands")
