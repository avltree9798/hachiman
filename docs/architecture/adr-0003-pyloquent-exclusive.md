# ADR-0003: Pyloquent is the sole cloud database interface

Status: accepted. Requirements: REQ-CLD-002..008/017.

All D1 reads, writes, schema changes and migrations go through Pyloquent (pinned
`==0.5.2`). `scripts/lint_pyloquent.py` blocks alternate DB packages, raw
escape hatches and direct binding primitives in CI. Each request gets its own
`ConnectionManager.from_binding`, because D1 transaction buffers live on the
connection. Atomic paths use single-row statements in one `db.batch()`, with
UNIQUE constraints as idempotency guards and compare-and-set updates outside
batches where a row count is needed.

Pyloquent defects are fixed upstream, not worked around: PYL-001 and PYL-002
(released in 0.5.1) and PYL-003 (released in 0.5.2). See `pyloquent-known-issues.md`.
