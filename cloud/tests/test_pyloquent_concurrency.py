"""PYL-003 regression through Hachiman's stack: with pyloquent >= 0.5.2 the D1
transaction buffer is context-scoped, so overlapping requests sharing one
connection get independent atomic batches."""

import asyncio

import pyloquent
from pyloquent import ConnectionManager

from support.fake_d1 import FakeD1
from db import run_migrations


def test_pinned_pyloquent_has_the_fixes():
    major, minor, patch = (int(x) for x in pyloquent.__version__.split("."))
    assert (major, minor, patch) >= (0, 5, 2)


async def test_concurrent_transactions_on_a_shared_connection_do_not_leak():
    d1 = FakeD1()
    await run_migrations(d1)
    shared = ConnectionManager.from_binding(d1)  # deliberately shared, as a naive Worker might
    a_open, b_open = asyncio.Event(), asyncio.Event()

    async def request(name: str, mine: asyncio.Event, other: asyncio.Event, fail: bool):
        try:
            async with shared.transaction() as conn:
                await conn.table("job_cursors").insert({"job": f"{name}-1", "cursor": None, "updated_at": "t"})
                mine.set()
                await other.wait()  # both transactions open at the same time
                await conn.table("job_cursors").insert({"job": f"{name}-2", "cursor": None, "updated_at": "t"})
                if fail:
                    raise RuntimeError("abort")
        except RuntimeError:
            pass

    await asyncio.gather(request("a", a_open, b_open, fail=False), request("b", b_open, a_open, fail=True))
    jobs = sorted(r[0] for r in d1.conn.execute("SELECT job FROM job_cursors"))
    assert jobs == ["a-1", "a-2"]  # b rolled back entirely; nothing of b leaked into a's batch
