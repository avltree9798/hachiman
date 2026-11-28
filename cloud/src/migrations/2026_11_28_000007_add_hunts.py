"""Fleet hunts: one query fanned out as signed per-device hunt commands."""

from pyloquent import Migration


class AddHunts(Migration):
    async def up(self, schema):
        def hunts(t):
            t.string("id", 36).primary().nullable(False)
            t.string("type", 24).nullable(False)
            t.string("value", 1024).nullable(False)
            t.string("group_id", 36)
            t.string("created_by", 36).nullable(False)
            t.string("created_at", 32).nullable(False)
            t.integer("targeted").nullable(False)
            t.index("created_at")

        await schema.create("hunts", hunts)

        def commands(t):
            t.string("hunt_id", 36)
            t.index("hunt_id")

        await schema.table("device_commands", commands)

    async def down(self, schema):
        await schema.drop_if_exists("hunts")
