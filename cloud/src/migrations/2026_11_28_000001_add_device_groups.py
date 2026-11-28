"""Device groups (one group per device). Policies and response actions target groups.

`alerts.group_id` is a denormalised copy of the reporting device's group, kept in
step in the same atomic batch whenever a device is moved or a group deleted, so
filtering alerts by group stays one indexed query (no IN-list of device IDs,
which would exceed D1's bound-parameter limit for large groups).
SQLite cannot add foreign keys with ALTER TABLE; integrity is kept by the service.
"""

from pyloquent import Migration


class AddDeviceGroups(Migration):
    async def up(self, schema):
        def groups(t):
            t.string("id", 36).primary().nullable(False)
            t.string("name", 64).nullable(False)
            t.string("name_key", 64).nullable(False)  # case-folded, for uniqueness
            t.string("description", 256)
            t.string("created_at", 32).nullable(False)
            t.string("updated_at", 32).nullable(False)
            t.unique("name_key")

        await schema.create("device_groups", groups)

        def devices(t):
            t.string("group_id", 36)
            t.index(["group_id", "created_at"])

        await schema.table("devices", devices)

        def alerts(t):
            t.string("group_id", 36)
            t.index(["group_id", "cloud_created_at"])

        await schema.table("alerts", alerts)

    async def down(self, schema):
        await schema.drop_if_exists("device_groups")
