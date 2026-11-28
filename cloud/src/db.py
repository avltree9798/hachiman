"""Request-scoped Pyloquent database context (REQ-CLD-002/006/007).

Each request builds its own ConnectionManager from the D1 binding and never
touches Pyloquent's process-global manager. Since pyloquent 0.5.2 the D1
transaction buffer is also scoped to the async context (PYL-003), so even a
shared connection would not mix statements from overlapping requests. The
per-request manager is kept as defence in depth.

Pyloquent D1 semantics this module relies on (verified in tests):
  * `atomic()` buffers single-row writes and sends them as ONE `db.batch()`;
    any failure (for example a UNIQUE violation) rolls back the whole batch.
  * Inside `atomic()`, writes return 0 and reads do not see buffered writes.
    Conditional logic must use constraint guards and WHERE clauses, never
    read-then-write.
  * Multi-row `insert([...])` joins the transaction batch since pyloquent
    0.5.1 (PYL-002). `Database.insert` still accepts single rows only, which
    keeps every batch statement within D1's 100-bound-parameter limit.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

from pyloquent import ConnectionManager, MigrationRunner, QueryBuilder, SchemaBuilder
from pyloquent.exceptions import QueryException

MIGRATIONS_PATH = Path(__file__).resolve().parent / "migrations"


class ConstraintViolation(Exception):
    """A UNIQUE/FOREIGN KEY/CHECK constraint rejected an atomic batch."""


class Database:
    def __init__(self, manager: ConnectionManager) -> None:
        self._manager = manager
        self._in_atomic = False
        self.query_count = 0

    @classmethod
    def from_binding(cls, binding: Any) -> "Database":
        return cls(ConnectionManager.from_binding(binding))

    def table(self, name: str) -> QueryBuilder[Any]:
        self.query_count += 1
        return self._manager.connection().table(name)

    async def insert(self, table: str, row: dict[str, Any]) -> None:
        if not isinstance(row, dict):
            raise TypeError("insert takes a single row; multi-row inserts bypass atomic batches")
        await self.table(table).insert(row)

    @asynccontextmanager
    async def atomic(self) -> AsyncIterator["Database"]:
        if self._in_atomic:
            raise RuntimeError("nested atomic batches are not supported")
        self._in_atomic = True
        try:
            async with self._manager.transaction():
                yield self
        except QueryException as exc:
            text = str(exc).upper()
            if "UNIQUE" in text or "CONSTRAINT" in text or "FOREIGN KEY" in text:
                raise ConstraintViolation(str(exc)) from exc
            raise
        finally:
            self._in_atomic = False


async def run_migrations(binding: Any) -> list[str]:
    """Apply pending Pyloquent migrations (tracked in the `migrations` table)."""
    manager = ConnectionManager.from_binding(binding)
    runner = MigrationRunner(manager.connection(), migrations_path=str(MIGRATIONS_PATH), schema=SchemaBuilder(manager))
    return await runner.run()
