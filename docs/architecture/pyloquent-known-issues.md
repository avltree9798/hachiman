# Pyloquent issues found by Hachiman

Hachiman pins Pyloquent exactly (REQ-CLD-004). Bugs are fixed upstream in
`avltree9798/pyloquent` and released. They are never worked around with raw SQL
or a direct binding (REQ-CLD-002/017). **There are no open issues.**

| ID | Issue | Status |
|---|---|---|
| PYL-001 | Nested `where(callable)` / `or_where(callable)` compiled to `AND (WHERE ...)`, which is invalid SQL on every dialect | **Fixed in 0.5.1** (`5cd2bf6`). Regression tests assert exact SQL on three dialects and run on real SQLite |
| PYL-002 | `D1BindingConnection.execute_many` sent its own `db.batch()` inside a transaction, so a multi-row `insert()` escaped the atomic batch and survived rollback | **Fixed in 0.5.1** (`5cd2bf6`) |
| PYL-003 | The D1 transaction buffer (`_in_tx`/`_tx_stmts`) lived on the connection, so overlapping requests sharing a connection mixed statements into one batch or hit a spurious "nested transactions" error. Models could resolve only a process-global manager | **Fixed in 0.5.2** (`112f190`). The buffer uses the base class's context-scoped `ContextVar` (each async context gets its own atomic batch), and the new `use_manager()` scopes a manager to the current context. Tested upstream (interleaved commit/rollback on one connection, Python 3.10–3.13) and in `cloud/tests/test_pyloquent_concurrency.py` |

M0 must still re-verify these semantics on deployed D1 (REQ-CLD-005).
