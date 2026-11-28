"""Per-group policy. scope is 'default' or a device_groups.id."""

from pyloquent import Migration


class AddGroupPolicies(Migration):
    async def up(self, schema):
        def policies(t):
            t.string("scope", 36).primary().nullable(False)
            t.text("settings_json").nullable(False)
            t.integer("version").nullable(False)
            t.string("updated_by", 36).nullable(False)
            t.string("updated_at", 32).nullable(False)

        await schema.create("group_policies", policies)

    async def down(self, schema):
        await schema.drop_if_exists("group_policies")
