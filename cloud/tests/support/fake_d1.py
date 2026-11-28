"""Test-only emulation of the Cloudflare D1 Worker binding contract.

This stands in for the *runtime* (env.DB), beneath Pyloquent's
D1BindingConnection, so tests exercise the production ORM path. Application
code never imports it; scripts/lint_pyloquent.py allowlists exactly this file.

Emulated semantics (per Cloudflare D1 docs):
  * prepare(sql).bind(*params).run()/all()/first()
  * batch([stmts]) executes atomically: all statements commit or none do.
  * Bound parameters per statement are capped at 100 (D1 limit), so tests
    catch ORM-generated statements that would fail on real D1.
  * Counts statements and rows for the budget assertions (REQ-CLD-015/016).
"""

from __future__ import annotations

import sqlite3
from typing import Any

MAX_BOUND_PARAMETERS = 100


class D1Error(Exception):
    pass


class FakeD1Statement:
    def __init__(self, db: "FakeD1", sql: str, params: tuple[Any, ...] = ()) -> None:
        self._db = db
        self.sql = sql
        self.params = params

    def bind(self, *params: Any) -> "FakeD1Statement":
        for p in params:
            if not (p is None or isinstance(p, (str, int, float, bytes))):
                raise D1Error(f"D1_TYPE_ERROR: Type '{type(p).__name__}' not supported")
        return FakeD1Statement(self._db, self.sql, params)

    async def run(self) -> dict[str, Any]:
        return self._db._execute([self])[0]

    async def all(self) -> dict[str, Any]:
        return await self.run()

    async def first(self) -> dict[str, Any] | None:
        res = await self.run()
        return res["results"][0] if res["results"] else None


class FakeD1:
    def __init__(self) -> None:
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.statements = 0
        self.invocations = 0
        self.rows_read = 0
        self.rows_written = 0
        self.fail_next_batch: Exception | None = None

    def prepare(self, sql: str) -> FakeD1Statement:
        return FakeD1Statement(self, sql)

    async def batch(self, stmts: list[FakeD1Statement]) -> list[dict[str, Any]]:
        if self.fail_next_batch is not None:
            exc, self.fail_next_batch = self.fail_next_batch, None
            raise exc
        return self._execute(stmts)

    async def exec(self, sql: str) -> dict[str, Any]:
        self.invocations += 1
        self.conn.executescript(sql)
        return {"count": 1, "duration": 0}

    def reset_counters(self) -> None:
        self.statements = self.invocations = self.rows_read = self.rows_written = 0

    def _execute(self, stmts: list[FakeD1Statement]) -> list[dict[str, Any]]:
        self.invocations += 1
        out = []
        cur = self.conn.cursor()
        cur.execute("BEGIN")
        try:
            for st in stmts:
                if len(st.params) > MAX_BOUND_PARAMETERS:
                    raise D1Error("too many SQL variables (D1 limit 100)")
                self.statements += 1
                cur.execute(st.sql, st.params)
                rows = [dict(r) for r in cur.fetchall()] if cur.description else []
                changes = cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
                self.rows_read += len(rows)
                self.rows_written += changes
                out.append(
                    {"results": rows, "success": True, "meta": {"changes": changes, "last_row_id": cur.lastrowid}}
                )
            cur.execute("COMMIT")
        except Exception:
            cur.execute("ROLLBACK")
            raise
        return out
