"""Incident endpoints (REQ-CLD-023): paginated list, detail, versioned status change."""

from __future__ import annotations

from typing import Any

from common import ApiError, Clock, bounded_int, is_uuid, not_found, schema_error
from db import Database
from repositories import audit
from services.alerts import STATUSES, TRANSITIONS, keyset_page, parse_limit, decode_cursor

COLUMNS = [
    "id", "correlation_rule_id", "correlation_rule_version", "first_seen_at", "last_seen_at", "severity", "status",
    "version", "summary", "explanation", "confidence", "platforms", "created_at",
]


class IncidentService:
    def __init__(self, db: Database, clock: Clock) -> None:
        self.db = db
        self.clock = clock

    async def list_incidents(self, params: dict[str, Any]) -> dict[str, Any]:
        if set(params) - {"status", "limit", "cursor"}:
            raise ApiError(400, "invalid_parameter", "unsupported parameter")
        limit = parse_limit(params.get("limit"))
        status = params.get("status")
        if status is not None and status not in STATUSES:
            raise schema_error("invalid status")
        cursor = params.get("cursor")
        if cursor is not None:
            decode_cursor(cursor)

        def build():
            q = self.db.table("incidents").select(*COLUMNS)
            return q.where("status", status) if status else q

        rows, nxt = await keyset_page(build, limit, cursor, "created_at")
        return {"items": rows, "next_cursor": nxt}

    async def get_incident(self, incident_id: str) -> dict[str, Any]:
        if not is_uuid(incident_id):
            raise not_found()
        row = await self.db.table("incidents").select(*COLUMNS).where("id", incident_id).first()
        if row is None:
            raise not_found()
        members = list(
            await self.db.table("incident_alerts").select("alert_id", "device_id").where("incident_id", incident_id).limit(100).get()
        )
        return {**row, "alert_ids": [m["alert_id"] for m in members], "device_ids": sorted({m["device_id"] for m in members})}

    async def update_status(self, incident_id: str, body: Any, *, actor_id: str, request_id: str) -> dict[str, Any]:
        if not isinstance(body, dict) or set(body) - {"status", "reason", "expected_version"}:
            raise schema_error("body must contain status, reason, expected_version")
        new = body.get("status")
        if new not in STATUSES:
            raise schema_error("invalid status")
        expected = bounded_int(body.get("expected_version"), "expected_version", 1, 2**31 - 1)
        reason = body.get("reason")
        if reason is not None and (not isinstance(reason, str) or len(reason) > 512):
            raise schema_error("reason too long")
        if new == "open" and not (reason or "").strip():
            raise schema_error("reopening requires a reason")
        if not is_uuid(incident_id):
            raise not_found()
        row = await self.db.table("incidents").select("id", "status", "version").where("id", incident_id).first()
        if row is None:
            raise not_found()
        if row["version"] != expected:
            raise ApiError(409, "conflict", "incident was modified; reload and retry")
        if (row["status"], new) not in TRANSITIONS:
            raise ApiError(409, "invalid_transition", f"cannot move from {row['status']} to {new}")
        changed = await (
            self.db.table("incidents").where("id", incident_id).where("version", expected).update({"status": new, "version": expected + 1})
        )
        if changed != 1:
            raise ApiError(409, "conflict", "incident was modified; reload and retry")
        await audit.record(
            self.db, actor_type="human", actor_id=actor_id, action="incident.status", target_id=incident_id,
            outcome="success", request_id=request_id, created_at=self.clock.now(), detail=f"{row['status']}->{new}",
        )
        return {"id": incident_id, "status": new, "version": expected + 1}
