"""Fleet hunting: "which Macs have this hash / app / login item / file?" Each target
Mac gets its own signed hunt command (verified on the device, run by the root
responder); results are aggregated here. Read-only on the devices."""

from __future__ import annotations

import json
from typing import Any

from common import ApiError, Clock, is_uuid, new_id, not_found, schema_error
from db import Database
from repositories import audit
from services.alerts import decode_cursor, keyset_page, parse_limit
from services.commands import CommandService, validate_params

FREE_MAX_DEVICES = 40  # D1 free plan: at most 50 statements per request
PAID_MAX_DEVICES = 200


class HuntService:
    def __init__(self, db: Database, clock: Clock, commands: CommandService, *, profile: str) -> None:
        self.db = db
        self.clock = clock
        self.commands = commands
        self.limit = FREE_MAX_DEVICES if profile == "free" else PAID_MAX_DEVICES

    async def create(self, body: Any, *, actor_id: str, request_id: str) -> dict[str, Any]:
        if not isinstance(body, dict) or set(body) - {"type", "value", "group_id"} or not {"type", "value"} <= set(body):
            raise schema_error("body must contain type and value and may contain group_id")
        params = validate_params("hunt", {"type": body["type"], "value": body["value"]})
        group_id = body.get("group_id")
        q = self.db.table("devices").select("id", "platform").where("status", "active")
        if group_id is not None:
            if not is_uuid(group_id) or await self.db.table("device_groups").select("id").where("id", group_id).first() is None:
                raise not_found()
            q = q.where("group_id", group_id)
        devices = list(await q.order_by("created_at").limit(5000).get())
        macs = [d["id"] for d in devices if d["platform"] == "macos"]
        targets = macs[: self.limit]
        hunt_id = new_id()
        now = self.clock.now()
        rows = [self.commands._row(d, "hunt", params, f"hunt {hunt_id[:8]}", actor_id, group_id, hunt_id) for d in targets]
        async with self.db.atomic():
            await self.db.insert("hunts", {"id": hunt_id, "type": params["type"], "value": params["value"], "group_id": group_id,
                                           "created_by": actor_id, "created_at": now, "targeted": len(rows)})
            for r in rows:
                await self.db.insert("device_commands", r)
            await audit.record(self.db, actor_type="human", actor_id=actor_id, action="hunt.create", target_id=hunt_id, outcome="success",
                               request_id=request_id, created_at=now, detail=json.dumps({**params, "devices": len(rows)})[:512])
        return {"id": hunt_id, **params, "group_id": group_id, "created_at": now, "targeted": len(rows),
                "skipped_unsupported": len(devices) - len(macs), "skipped_over_limit": len(macs) - len(targets)}

    async def list(self, params: dict[str, Any]) -> dict[str, Any]:
        if set(params) - {"limit", "cursor"}:
            raise ApiError(400, "invalid_parameter", "unsupported parameter")
        cursor = params.get("cursor")
        if cursor is not None:
            decode_cursor(cursor)
        rows, nxt = await keyset_page(lambda: self.db.table("hunts").select("id", "type", "value", "group_id", "created_by", "created_at", "targeted"),
                                      parse_limit(params.get("limit")), cursor, "created_at")
        return {"items": rows, "next_cursor": nxt}

    async def get(self, hunt_id: str) -> dict[str, Any]:
        if not is_uuid(hunt_id):
            raise not_found()
        h = await self.db.table("hunts").select("id", "type", "value", "group_id", "created_by", "created_at", "targeted").where("id", hunt_id).first()
        if h is None:
            raise not_found()
        cmds = list(await self.db.table("device_commands").select("id", "device_id", "status", "not_after", "result_json")
                    .where("hunt_id", hunt_id).limit(PAID_MAX_DEVICES).get())
        labels: dict[str, Any] = {}
        ids = [c["device_id"] for c in cmds]
        for i in range(0, len(ids), 90):  # D1 binds at most 100 parameters per statement
            for d in await self.db.table("devices").select("id", "label").where_in("id", ids[i:i + 90]).get():
                labels[d["id"]] = d["label"]
        devices = []
        for c in cmds:
            status = c["status"]
            if status == "pending" and c["not_after"] <= self.clock.now():
                status = "expired"
            result = json.loads(c["result_json"]) if c["result_json"] else None
            out = (result or {}).get("output") or {}
            devices.append({"device_id": c["device_id"], "label": labels.get(c["device_id"]), "status": status,
                            "matches": out.get("matches", []) if isinstance(out, dict) else [],
                            "detail": (result or {}).get("detail")})
        done = [d for d in devices if d["status"] in ("succeeded", "failed", "rejected", "expired")]
        return {**h, "devices": devices,
                "summary": {"devices": len(devices), "completed": len(done), "with_matches": sum(1 for d in devices if d["matches"])}}
