"""Device groups (one per device). Admin-only changes, all audited."""

from __future__ import annotations

import json
import re
import unicodedata
from typing import Any

from common import ApiError, Clock, bounded_str, is_uuid, new_id, not_found, schema_error
from db import ConstraintViolation, Database
from repositories import audit

GROUP_COLUMNS = ["id", "name", "description", "created_at", "updated_at"]
MAX_GROUPS = 200
MAX_COUNTED_DEVICES = 10_000


def clean_name(value: Any) -> str:
    name = bounded_str(value, "name", 64)
    assert name is not None
    name = name.strip()
    if not name or any(unicodedata.category(c).startswith("C") for c in name):
        raise schema_error("name must be 1-64 printable characters")
    return name


def clean_description(value: Any) -> str | None:
    d = bounded_str(value, "description", 256, required=False)
    if d is not None and any(unicodedata.category(c) == "Cc" and c not in "\n" for c in d):
        raise schema_error("description has control characters")
    return d or None


def group_filter(value: Any) -> str | None:
    """Query parameter: a group UUID, or 'none' for ungrouped. Returns '' for none."""
    if value is None:
        return None
    if value == "none":
        return ""
    if not is_uuid(value):
        raise schema_error("invalid group_id")
    return value


class GroupService:
    def __init__(self, db: Database, clock: Clock) -> None:
        self.db = db
        self.clock = clock

    async def names(self) -> dict[str, str]:
        rows = await self.db.table("device_groups").select("id", "name").limit(MAX_GROUPS).get()
        return {r["id"]: r["name"] for r in rows}

    async def list_groups(self) -> dict[str, Any]:
        groups = list(await self.db.table("device_groups").select(*GROUP_COLUMNS).order_by("name_key").limit(MAX_GROUPS).get())
        # One bounded query for all counts (the free plan caps queries per request).
        counts: dict[str, int] = {}
        for r in await self.db.table("devices").select("group_id").where("status", "active").where_not_null("group_id").limit(MAX_COUNTED_DEVICES).get():
            counts[r["group_id"]] = counts.get(r["group_id"], 0) + 1
        return {"items": [{**g, "device_count": counts.get(g["id"], 0)} for g in groups]}

    async def _get(self, group_id: str) -> dict[str, Any]:
        if not is_uuid(group_id):
            raise not_found()
        row = await self.db.table("device_groups").select(*GROUP_COLUMNS).where("id", group_id).first()
        if row is None:
            raise not_found()
        return row

    async def create(self, body: Any, *, actor_id: str, request_id: str) -> dict[str, Any]:
        if not isinstance(body, dict) or set(body) - {"name", "description"} or "name" not in body:
            raise schema_error("body must contain name and may contain description")
        name, desc = clean_name(body["name"]), clean_description(body.get("description"))
        now = self.clock.now()
        row = {"id": new_id(), "name": name, "name_key": name.casefold()[:64], "description": desc, "created_at": now, "updated_at": now}
        try:
            async with self.db.atomic():
                await self.db.insert("device_groups", row)
                await audit.record(self.db, actor_type="human", actor_id=actor_id, action="group.create", target_id=row["id"],
                                   outcome="success", request_id=request_id, created_at=now, detail=json.dumps({"name": name})[:512])
        except ConstraintViolation:
            raise ApiError(409, "conflict", "a group with that name already exists") from None
        row.pop("name_key")
        return {**row, "device_count": 0}

    async def update(self, group_id: str, body: Any, *, actor_id: str, request_id: str) -> dict[str, Any]:
        if not isinstance(body, dict) or not body or set(body) - {"name", "description"}:
            raise schema_error("body may contain name and description")
        row = await self._get(group_id)
        update: dict[str, Any] = {"updated_at": self.clock.now()}
        if "name" in body:
            update["name"] = clean_name(body["name"])
            update["name_key"] = update["name"].casefold()[:64]
        if "description" in body:
            update["description"] = clean_description(body["description"])
        try:
            async with self.db.atomic():
                await self.db.table("device_groups").where("id", group_id).update(update)
                await audit.record(self.db, actor_type="human", actor_id=actor_id, action="group.update", target_id=group_id,
                                   outcome="success", request_id=request_id, created_at=update["updated_at"],
                                   detail=json.dumps({k: v for k, v in update.items() if k in ("name", "description")})[:512])
        except ConstraintViolation:
            raise ApiError(409, "conflict", "a group with that name already exists") from None
        update.pop("name_key", None)
        return {**row, **update}

    async def delete(self, group_id: str, *, actor_id: str, request_id: str) -> dict[str, Any]:
        await self._get(group_id)
        now = self.clock.now()
        async with self.db.atomic():
            # Members become ungrouped in the same batch: no dangling references.
            await self.db.table("devices").where("group_id", group_id).update({"group_id": None})
            await self.db.table("alerts").where("group_id", group_id).update({"group_id": None})
            await self.db.table("group_policies").where("scope", group_id).delete()
            await self.db.table("device_groups").where("id", group_id).delete()
            await audit.record(self.db, actor_type="human", actor_id=actor_id, action="group.delete", target_id=group_id,
                               outcome="success", request_id=request_id, created_at=now)
        return {"id": group_id, "deleted": True}

    async def assign(self, device_id: str, body: Any, *, actor_id: str, request_id: str) -> dict[str, Any]:
        if not isinstance(body, dict) or set(body) != {"group_id"}:
            raise schema_error("body must contain group_id (a group id or null)")
        gid = body["group_id"]
        if gid is not None and not is_uuid(gid):
            raise schema_error("group_id must be a group id or null")
        if not is_uuid(device_id):
            raise not_found()
        device = await self.db.table("devices").select("id", "group_id").where("id", device_id).first()
        if device is None:
            raise not_found()
        group = await self._get(gid) if gid is not None else None
        now = self.clock.now()
        async with self.db.atomic():
            await self.db.table("devices").where("id", device_id).update({"group_id": gid})
            await self.db.table("alerts").where("device_id", device_id).update({"group_id": gid})
            await audit.record(self.db, actor_type="human", actor_id=actor_id,
                               action="device.group_assign" if gid else "device.group_clear", target_id=device_id,
                               outcome="success", request_id=request_id, created_at=now,
                               detail=json.dumps({"from": device["group_id"], "to": gid}))
        return {"device_id": device_id, "group": {"id": group["id"], "name": group["name"]} if group else None}
