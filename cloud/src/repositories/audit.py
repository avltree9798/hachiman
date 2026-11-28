"""Audit log repository (security-sensitive state changes only; REQ-CLD-010)."""

from __future__ import annotations

from common import new_id
from db import Database


async def record(
    db: Database,
    *,
    actor_type: str,
    actor_id: str,
    action: str,
    target_id: str | None,
    outcome: str,
    request_id: str,
    created_at: str,
    detail: str | None = None,
) -> None:
    """Writes an audit row. Callers must never pass secrets in `detail`."""
    await db.insert(
        "audit_log",
        {
            "id": new_id(),
            "actor_type": actor_type,
            "actor_id": actor_id[:64],
            "action": action,
            "target_id": target_id,
            "outcome": outcome,
            "request_id": request_id[:64],
            "detail": (detail or None) and detail[:512],
            "created_at": created_at,
        },
    )
