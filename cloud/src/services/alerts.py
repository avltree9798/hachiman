"""Human alert workflows: bounded indexed listing, detail, disposition, notes.

REQ-CLD-014: cursor pagination over (cloud_created_at, id), default limit 50,
max 100, no arbitrary sorting or SQL. REQ-DET-012: cloud disposition is
independent of local state and never erases local evidence.
"""

from __future__ import annotations

import base64
import binascii
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from common import ApiError, Clock, TIME_RE, bounded_int, fmt, is_uuid, new_id, not_found, parse_time, schema_error
from services.groups import group_filter
from db import Database
from repositories import audit

STATUSES = {"open", "acknowledged", "resolved", "false_positive"}
SEVERITIES = {"informational", "low", "medium", "high", "critical"}
PLATFORMS = {"macos", "ios"}
TRANSITIONS = {
    ("open", "acknowledged"),
    ("open", "resolved"),
    ("open", "false_positive"),
    ("acknowledged", "resolved"),
    ("acknowledged", "false_positive"),
    ("acknowledged", "open"),
    ("resolved", "open"),
    ("false_positive", "open"),
}
LIST_PARAMS = {"status", "severity", "platform", "device_id", "group_id", "since", "until", "limit", "cursor"}
LIST_COLUMNS = [
    "id", "device_id", "platform", "rule_id", "rule_version", "reported_severity", "confidence", "first_seen_at",
    "last_seen_at", "count", "status", "version", "summary", "cloud_created_at",
]
MAX_NOTE = 2048


def encode_cursor(created_at: str, alert_id: str) -> str:
    raw = json.dumps([created_at, alert_id], separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def decode_cursor(cursor: Any) -> tuple[str, str]:
    bad = ApiError(400, "invalid_cursor", "cursor is invalid")
    if not isinstance(cursor, str) or not 1 <= len(cursor) <= 200:
        raise bad
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        value = json.loads(raw)
    except (binascii.Error, ValueError, UnicodeDecodeError):
        raise bad from None
    if (
        not isinstance(value, list)
        or len(value) != 2
        or not isinstance(value[0], str)
        or not TIME_RE.match(value[0])
        or not is_uuid(value[1])
        or encode_cursor(value[0], value[1]) != cursor
    ):
        raise bad
    return value[0], value[1]


def parse_limit(raw: Any) -> int:
    if raw is None:
        return 50
    if not isinstance(raw, str) or not raw.isdigit() or len(raw) > 3:
        raise ApiError(400, "invalid_limit", "limit must be 1..100")
    value = int(raw)
    if not 1 <= value <= 100:
        raise ApiError(400, "invalid_limit", "limit must be 1..100")
    return value


async def keyset_page(build, limit: int, cursor: str | None, time_col: str) -> tuple[list[dict[str, Any]], str | None]:
    """Descending keyset page over (time_col, id): one bounded indexed query.

    Requires pyloquent >= 0.5.1 (nested where groups; PYL-001 fixed upstream).
    `build()` must return a fresh, already-filtered query builder.
    """
    q = build()
    if cursor is not None:
        t, cid = decode_cursor(cursor)
        q = q.where(lambda w: w.where(time_col, "<", t).or_where(lambda x: x.where(time_col, t).where("id", "<", cid)))
    rows = list(await q.order_by(time_col, "desc").order_by("id", "desc").limit(limit + 1).get())
    more = len(rows) > limit
    rows = rows[:limit]
    nxt = encode_cursor(rows[-1][time_col], rows[-1]["id"]) if more and rows else None
    return rows, nxt


class AlertService:
    def __init__(self, db: Database, clock: Clock) -> None:
        self.db = db
        self.clock = clock

    async def list_alerts(self, params: dict[str, Any]) -> dict[str, Any]:
        unknown = set(params) - LIST_PARAMS
        if unknown:
            raise ApiError(400, "invalid_parameter", f"unsupported parameter(s): {sorted(unknown)}")
        limit = parse_limit(params.get("limit"))
        filters: list[tuple] = []
        if (s := params.get("status")) is not None:
            if s not in STATUSES:
                raise schema_error("invalid status")
            filters.append(("status", "=", s))
        if (sev := params.get("severity")) is not None:
            if sev not in SEVERITIES:
                raise schema_error("invalid severity")
            filters.append(("reported_severity", "=", sev))
        if (p := params.get("platform")) is not None:
            if p not in PLATFORMS:
                raise schema_error("invalid platform")
            filters.append(("platform", "=", p))
        if (d := params.get("device_id")) is not None:
            if not is_uuid(d):
                raise schema_error("invalid device_id")
            filters.append(("device_id", "=", d))
        group = group_filter(params.get("group_id"))
        if group is not None:
            filters.append(("group_id", "=", group or None))
        for name, op in (("since", ">="), ("until", "<")):
            if (v := params.get(name)) is not None:
                if parse_time(v) is None:
                    raise schema_error(f"invalid {name}")
                filters.append(("cloud_created_at", op, v))
        cursor = params.get("cursor")
        if cursor is not None:
            decode_cursor(cursor)  # validate before any query

        def build():
            q = self.db.table("alerts").select(*LIST_COLUMNS)
            for col, op, val in filters:
                q = q.where_null(col) if val is None else q.where(col, op, val)
            return q

        rows, nxt = await keyset_page(build, limit, cursor, "cloud_created_at")
        return {"items": rows, "next_cursor": nxt}

    async def get_alert(self, alert_id: str) -> dict[str, Any]:
        if not is_uuid(alert_id):
            raise not_found()
        row = await self.db.table("alerts").where("id", alert_id).first()
        if row is None:
            raise not_found()
        notes = list(
            await self.db.table("alert_notes")
            .select("id", "author_id", "text", "created_at")
            .where("alert_id", alert_id)
            .order_by("created_at", "asc")
            .limit(100)
            .get()
        )
        evidence = json.loads(row.pop("evidence_json"))
        return {**row, "evidence": evidence, "evidence_scope": "redacted_excerpt_full_evidence_remains_local", "notes": notes}

    async def related(self, alert_id: str) -> dict[str, Any]:
        """Investigation context: the same device's alerts within a day either side (timeline),
        and other devices that alerted on the same executable or indicator in the last 30 days."""
        if not is_uuid(alert_id):
            raise not_found()
        row = await self.db.table("alerts").select("id", "device_id", "cloud_created_at", "target_sha256", "ioc").where("id", alert_id).first()
        if row is None:
            raise not_found()
        cols = ["id", "device_id", "rule_id", "reported_severity", "status", "summary", "count", "first_seen_at", "last_seen_at", "cloud_created_at",
                "target_sha256"]
        t = datetime.strptime(row["cloud_created_at"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
        lo, hi = fmt(t - timedelta(days=1)), fmt(t + timedelta(days=1))
        timeline = list(await self.db.table("alerts").select(*cols).where("device_id", row["device_id"])
                        .where("cloud_created_at", ">=", lo).where("cloud_created_at", "<=", hi)
                        .order_by("cloud_created_at", "asc").limit(100).get())
        elsewhere: list[dict[str, Any]] = []
        since = fmt(t - timedelta(days=30))
        for key in ("target_sha256", "ioc"):
            if row[key]:
                elsewhere += list(await self.db.table("alerts").select(*cols).where(key, row[key]).where("cloud_created_at", ">=", since)
                                  .where("device_id", "!=", row["device_id"]).order_by("cloud_created_at", "desc").limit(50).get())
        seen: set[str] = set()
        others = [a for a in elsewhere if not (a["id"] in seen or seen.add(a["id"]))]
        labels = {d["id"]: d["label"] for d in await self.db.table("devices").select("id", "label")
                  .where_in("id", list({a["device_id"] for a in others})[:90] or ["-"]).get()}
        for a in others:
            a["device_label"] = labels.get(a["device_id"])
        return {"timeline": timeline, "other_devices": others[:50], "devices_affected": len({a["device_id"] for a in others})}

    async def update_disposition(self, alert_id: str, body: Any, *, actor_id: str, request_id: str) -> dict[str, Any]:
        if not isinstance(body, dict) or set(body) - {"status", "reason", "expected_version"}:
            raise schema_error("body must contain status, reason, expected_version")
        new = body.get("status")
        if new not in STATUSES:
            raise schema_error("invalid status")
        expected = bounded_int(body.get("expected_version"), "expected_version", 1, 2**31 - 1)
        reason = body.get("reason")
        if reason is not None and (not isinstance(reason, str) or len(reason) > 512):
            raise schema_error("reason must be at most 512 characters")
        if new == "open" and not (reason or "").strip():
            raise schema_error("reopening requires a reason")
        if not is_uuid(alert_id):
            raise not_found()
        row = await self.db.table("alerts").select("id", "status", "version").where("id", alert_id).first()
        if row is None:
            raise not_found()
        if row["version"] != expected:
            raise ApiError(409, "conflict", "alert was modified; reload and retry")
        if (row["status"], new) not in TRANSITIONS:
            raise ApiError(409, "invalid_transition", f"cannot move from {row['status']} to {new}")
        now = self.clock.now()
        # Compare-and-set on version; runs outside a batch so the row count is visible.
        changed = await (
            self.db.table("alerts")
            .where("id", alert_id)
            .where("version", expected)
            .where("status", row["status"])
            .update({"status": new, "status_reason": reason, "version": expected + 1, "updated_at": now})
        )
        if changed != 1:
            raise ApiError(409, "conflict", "alert was modified; reload and retry")
        await audit.record(
            self.db, actor_type="human", actor_id=actor_id, action="alert.disposition", target_id=alert_id,
            outcome="success", request_id=request_id, created_at=now, detail=f"{row['status']}->{new}",
        )
        return {"id": alert_id, "status": new, "version": expected + 1}

    async def add_note(self, alert_id: str, body: Any, *, author_id: str, request_id: str) -> dict[str, Any]:
        if not isinstance(body, dict) or set(body) != {"text"}:
            raise schema_error("body must contain text")
        text = body["text"]
        if not isinstance(text, str) or not text.strip() or len(text.encode("utf-8")) > MAX_NOTE:
            raise schema_error("note text must be 1..2048 bytes")
        if not is_uuid(alert_id) or await self.db.table("alerts").select("id").where("id", alert_id).first() is None:
            raise not_found()
        note = {"id": new_id(), "alert_id": alert_id, "author_id": author_id, "text": text, "created_at": self.clock.now()}
        await self.db.insert("alert_notes", note)
        return note
