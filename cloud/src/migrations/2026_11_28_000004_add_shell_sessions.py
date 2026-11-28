"""Live shell sessions and their recording (every input and output chunk)."""

from pyloquent import Migration


class AddShellSessions(Migration):
    async def up(self, schema):
        def sessions(t):
            t.string("id", 36).primary().nullable(False)
            t.string("device_id", 36).nullable(False)
            t.string("opened_by", 36).nullable(False)
            t.string("reason", 256).nullable(False)
            t.string("status", 16).nullable(False)  # pending|active|closed
            t.string("close_reason", 32)
            t.string("command_id", 36).nullable(False)
            t.string("created_at", 32).nullable(False)
            t.string("expires_at", 32).nullable(False)
            t.string("started_at", 32)
            t.string("closed_at", 32)
            t.integer("in_seq").nullable(False)
            t.integer("out_seq").nullable(False)
            t.integer("bytes").nullable(False)
            t.index(["device_id", "status"])
            t.index(["device_id", "created_at"])

        await schema.create("shell_sessions", sessions)

        def chunks(t):
            t.string("session_id", 36).nullable(False)
            t.string("direction", 3).nullable(False)  # in|out
            t.integer("seq").nullable(False)
            t.string("kind", 8).nullable(False)  # data|resize|close|eof
            t.text("data")
            t.text("envelope")  # signed, for input chunks
            t.string("created_at", 32).nullable(False)
            t.unique(["session_id", "direction", "seq"])

        await schema.create("shell_chunks", chunks)

    async def down(self, schema):
        await schema.drop_if_exists("shell_chunks")
        await schema.drop_if_exists("shell_sessions")
