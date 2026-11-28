"""Alert exceptions: known-good software that a rule keeps flagging.

An exception names a rule (or every rule) and one thing to match in a new
alert: the file SHA-256, the code-signing identifier, the signing team ID, or a
path prefix. Matching alerts are recorded as false positives with the exception
as the reason, and send no notification and trigger no automatic response. They
can be limited to a group and can expire. Every exception is audited and counts
its hits, so a too-broad one is visible.
"""

from __future__ import annotations

import json
import re
from typing import Any

from common import ApiError, Clock, bounded_str, fmt, is_uuid, new_id, not_found, schema_error
from db import Database
from repositories import audit

MATCH_TYPES = {"sha256", "signing_id", "team_id", "path_prefix"}
RULE_RE = re.compile(r"(\*|[A-Z0-9-]{1,32})\Z")
MAX_EXCEPTIONS = 500
EVIDENCE_KEYS = {
    "sha256": {"sha256", "executable_sha256"},
    "signing_id": {"signing_id"},
    "team_id": {"team_id"},
    "path_prefix": {"executable_path", "path"},
}


def evidence_values(evidence: Any, keys: set[str], depth: int = 0) -> list[str]:
    """String values under any of `keys`, anywhere in the (bounded) evidence object."""
    out: list[str] = []
    if depth > 6:
        return out
    if isinstance(evidence, dict):
        for k, v in evidence.items():
            if k in keys and isinstance(v, str):
                out.append(v)
            elif isinstance(v, (dict, list)):
                out += evidence_values(v, keys, depth + 1)
    elif isinstance(evidence, list):
        for v in evidence[:50]:
            out += evidence_values(v, keys, depth + 1)
    return out


def matches(exc: dict[str, Any], alert: dict[str, Any], evidence: Any) -> bool:
    if exc["rule_id"] not in ("*", alert["rule_id"]):
        return False
    t, v = exc["match_type"], exc["value"]
    values = evidence_values(evidence, EVIDENCE_KEYS[t])
    if t == "sha256":
        values.append(alert.get("target_sha256") or "")
        return v in values
    if t == "path_prefix":
        return any(p == v or p.startswith(v.rstrip("/") + "/") for p in values)
    return v in values


def validate(body: Any) -> dict[str, Any]:
    if not isinstance(body, dict) or set(body) - {"rule_id", "match_type", "value", "group_id", "reason", "expires_at"} \
            or not {"rule_id", "match_type", "value", "reason"} <= set(body):
        raise schema_error("body must contain rule_id, match_type, value and reason; may contain group_id and expires_at")
    rule, t, value = body["rule_id"], body["match_type"], body["value"]
    if not isinstance(rule, str) or not RULE_RE.match(rule):
        raise schema_error("rule_id must be a rule ID or *")
    if t not in MATCH_TYPES:
        raise schema_error("match_type must be sha256, signing_id, team_id or path_prefix")
    if not isinstance(value, str):
        raise schema_error("value must be a string")
    if t == "sha256" and not re.fullmatch(r"[0-9a-f]{64}", value):
        raise schema_error("sha256 must be 64 lowercase hex characters")
    if t == "team_id" and not re.fullmatch(r"[A-Z0-9]{10}", value):
        raise schema_error("team_id must be 10 uppercase letters or digits")
    if t == "signing_id" and not re.fullmatch(r"[A-Za-z0-9._-]{1,255}", value):
        raise schema_error("signing_id must be a code-signing identifier")
    if t == "path_prefix":
        parts = value.split("/")
        # Too-broad prefixes would hide everything under them.
        if not value.startswith("/") or ".." in parts or "\x00" in value or len(value) > 1024 or len([p for p in parts if p]) < 2:
            raise schema_error("path_prefix must be an absolute path at least two folders deep, without '..'")
    if rule == "*" and t in ("path_prefix", "team_id"):
        raise schema_error("an exception for every rule must name a SHA-256 or signing identifier, not a path or team")
    group = body.get("group_id")
    if group is not None and not is_uuid(group):
        raise schema_error("group_id must be a UUID")
    reason = bounded_str(body["reason"], "reason", 256)
    expires = body.get("expires_at")
    if expires is not None and (not isinstance(expires, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z", expires)):
        raise schema_error("expires_at must be an RFC 3339 UTC time")
    return {"rule_id": rule, "match_type": t, "value": value, "group_id": group, "reason": reason, "expires_at": expires}


class ExceptionService:
    def __init__(self, db: Database, clock: Clock) -> None:
        self.db, self.clock = db, clock

    async def list(self) -> dict[str, Any]:
        rows = list(await self.db.table("alert_exceptions").order_by("created_at", "desc").limit(MAX_EXCEPTIONS).get())
        return {"items": rows}

    async def create(self, body: Any, *, actor_id: str, request_id: str) -> dict[str, Any]:
        v = validate(body)
        if v["group_id"] and await self.db.table("device_groups").select("id").where("id", v["group_id"]).first() is None:
            raise not_found()
        if await self.db.table("alert_exceptions").count() >= MAX_EXCEPTIONS:
            raise ApiError(409, "too_many_exceptions", f"at most {MAX_EXCEPTIONS} exceptions")
        now = self.clock.now()
        row = {"id": new_id(), **v, "created_by": actor_id, "created_at": now, "hits": 0, "last_hit_at": None}
        async with self.db.atomic():
            await self.db.insert("alert_exceptions", row)
            await audit.record(self.db, actor_type="human", actor_id=actor_id, action="exception.create", target_id=row["id"],
                               outcome="success", request_id=request_id, created_at=now,
                               detail=json.dumps({k: v[k] for k in ("rule_id", "match_type", "value", "group_id")})[:512])
        return row

    async def delete(self, exc_id: str, *, actor_id: str, request_id: str) -> None:
        if not is_uuid(exc_id) or await self.db.table("alert_exceptions").select("id").where("id", exc_id).first() is None:
            raise not_found()
        async with self.db.atomic():
            await self.db.table("alert_exceptions").where("id", exc_id).delete()
            await audit.record(self.db, actor_type="human", actor_id=actor_id, action="exception.delete", target_id=exc_id,
                               outcome="success", request_id=request_id, created_at=self.clock.now())

    async def apply(self, device: dict[str, Any], alert: dict[str, Any]) -> dict[str, Any] | None:
        """Checks a newly created alert. On a match, records it as a false positive and returns the exception."""
        now = self.clock.now()
        candidates = list(await self.db.table("alert_exceptions").where_in("rule_id", ["*", alert["rule_id"]]).limit(MAX_EXCEPTIONS).get())
        evidence = alert.get("evidence") or {}
        for exc in candidates:
            if exc["expires_at"] and exc["expires_at"] <= now:
                continue
            if exc["group_id"] and exc["group_id"] != device.get("group_id"):
                continue
            if not matches(exc, alert, evidence):
                continue
            await self.db.table("alerts").where("id", alert["alert_id"]).where("device_id", device["id"]).where("version", 1).update(
                {"status": "false_positive", "status_reason": f"exception:{exc['id']}"[:256], "updated_at": now})
            await self.db.table("alert_exceptions").where("id", exc["id"]).update({"hits": exc["hits"] + 1, "last_hit_at": now})
            return exc
        return None


__all__ = ["ExceptionService", "fmt"]
