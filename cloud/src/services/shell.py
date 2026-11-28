"""Live shell: an admin-opened, recorded, time-limited root shell on one Mac.

Gates (all required): the device's effective policy allows it; the admin
re-authenticated within the last 10 minutes; the Mac opted in locally (checked
on the device, which the console cannot change). Every input chunk is signed
with the response-action key and verified on the device, so database access
alone cannot type into a session. Everything typed and printed is recorded.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
from datetime import timedelta
from typing import Any

from common import ApiError, Clock, bounded_str, fmt, is_uuid, new_id, not_found, schema_error
from db import ConstraintViolation, Database
from repositories import audit
from services.commands import CommandService, canonical
from services.group_policies import GroupPolicyService

MAX_SESSION = timedelta(minutes=30)
MAX_INPUT_BYTES = 4096
MAX_OUTPUT_BYTES = 16 * 1024
MAX_RECORDING_BYTES = 8 * 1024 * 1024
PAGE = 64
# Free-plan D1 allows 50 queries per request: a long-poll makes 2 per round.
POLL_INTERVAL = 0.75
MAX_WAIT = 9.0
SESSION_COLUMNS = ["id", "device_id", "opened_by", "reason", "status", "close_reason", "command_id", "created_at", "expires_at",
                   "started_at", "closed_at", "in_seq", "out_seq", "bytes"]


def _b64(value: Any, limit: int) -> bytes:
    if not isinstance(value, str) or len(value) > (limit * 4) // 3 + 4:
        raise schema_error("data must be base64")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise schema_error("data must be base64") from None
    if len(raw) > limit:
        raise schema_error(f"data exceeds {limit} bytes")
    return raw


def _wait(params: dict[str, Any]) -> float:
    try:
        w = float(params.get("wait", "0"))
    except ValueError:
        raise schema_error("wait must be a number of seconds") from None
    return max(0.0, min(MAX_WAIT, w))


def _after(params: dict[str, Any]) -> int:
    v = params.get("after", "0")
    if not isinstance(v, str) or not v.isdigit() or len(v) > 12:
        raise schema_error("after must be a non-negative integer")
    return int(v)


class ShellService:
    def __init__(self, db: Database, clock: Clock, commands: CommandService) -> None:
        self.db = db
        self.clock = clock
        self.commands = commands

    async def _session(self, sid: str) -> dict[str, Any]:
        if not is_uuid(sid):
            raise not_found()
        row = await self.db.table("shell_sessions").select(*SESSION_COLUMNS).where("id", sid).first()
        if row is None:
            raise not_found()
        return await self._expire_if_due(row)

    async def _expire_if_due(self, row: dict[str, Any]) -> dict[str, Any]:
        if row["status"] != "closed" and row["expires_at"] <= self.clock.now():
            await self._close(row, "expired", actor_type="system", actor_id="expiry", request_id="expiry")
            row = {**row, "status": "closed", "close_reason": "expired"}
        return row

    async def _close(self, row: dict[str, Any], reason: str, *, actor_type: str, actor_id: str, request_id: str) -> None:
        now = self.clock.now()
        async with self.db.atomic():
            await self.db.table("shell_sessions").where("id", row["id"]).where("status", "!=", "closed").update(
                {"status": "closed", "close_reason": reason, "closed_at": now})
            await audit.record(self.db, actor_type=actor_type, actor_id=actor_id, action="shell.close", target_id=row["id"],
                               outcome="success", request_id=request_id, created_at=now, detail=reason)

    @staticmethod
    def view(row: dict[str, Any]) -> dict[str, Any]:
        return {k: row[k] for k in SESSION_COLUMNS if k not in ("in_seq", "out_seq")}

    # ------------------------------------------------------------ console

    async def open(self, device_id: str, body: Any, *, actor_id: str, request_id: str) -> dict[str, Any]:
        if not isinstance(body, dict) or set(body) != {"reason"}:
            raise schema_error("body must contain reason")
        reason = bounded_str(body["reason"], "reason", 256)
        assert reason is not None
        if not reason.strip():
            raise schema_error("a reason is required for the audit log")
        if not is_uuid(device_id):
            raise not_found()
        device = await self.db.table("devices").select("id", "platform", "status", "group_id").where("id", device_id).first()
        if device is None:
            raise not_found()
        if device["status"] != "active" or device["platform"] != "macos":
            raise ApiError(422, "unsupported_device", "live shell is available for active macOS devices")
        policy = await GroupPolicyService(self.db, self.clock).effective_payload(device, deployment_id=self.commands.deployment_id)
        if not policy["settings"]["allow_live_shell"]:
            raise ApiError(403, "shell_not_allowed_by_policy", "this device's policy does not allow live shell")
        open_rows = list(await self.db.table("shell_sessions").select(*SESSION_COLUMNS).where("device_id", device_id).where("status", "!=", "closed").limit(5).get())
        for r in open_rows:
            if (await self._expire_if_due(r))["status"] != "closed":
                raise ApiError(409, "session_exists", "a shell session is already open on this device")
        now = self.clock.now_dt()
        sid = new_id()
        cmd = self.commands._row(device_id, "shell_open", {"session_id": sid, "max_seconds": int(MAX_SESSION.total_seconds())}, reason, actor_id, None)
        row = {"id": sid, "device_id": device_id, "opened_by": actor_id, "reason": reason, "status": "pending", "close_reason": None,
               "command_id": cmd["id"], "created_at": fmt(now), "expires_at": fmt(now + MAX_SESSION), "started_at": None, "closed_at": None,
               "in_seq": 0, "out_seq": 0, "bytes": 0}
        async with self.db.atomic():
            await self.db.insert("shell_sessions", row)
            await self.db.insert("device_commands", cmd)
            await audit.record(self.db, actor_type="human", actor_id=actor_id, action="shell.open", target_id=device_id,
                               outcome="success", request_id=request_id, created_at=fmt(now), detail=json.dumps({"session": sid, "reason": reason})[:512])
        return self.view(row)

    async def get(self, sid: str) -> dict[str, Any]:
        return self.view(await self._session(sid))

    async def send_input(self, sid: str, body: Any, *, actor_id: str) -> dict[str, Any]:
        if not isinstance(body, dict) or body.get("kind") not in ("data", "resize"):
            raise schema_error("kind must be data or resize")
        kind = body["kind"]
        payload: dict[str, Any]
        if kind == "data":
            if set(body) != {"kind", "data"}:
                raise schema_error("data input takes kind and data")
            raw = _b64(body["data"], MAX_INPUT_BYTES)
            payload = {"data": base64.b64encode(raw).decode(), "cols": None, "rows": None}
        else:
            if set(body) != {"kind", "cols", "rows"}:
                raise schema_error("resize takes kind, cols and rows")
            cols, rows = body["cols"], body["rows"]
            if type(cols) is not int or type(rows) is not int or not 10 <= cols <= 500 or not 5 <= rows <= 300:
                raise schema_error("cols must be 10-500 and rows 5-300")
            raw = b""
            payload = {"data": None, "cols": cols, "rows": rows}
        s = await self._session(sid)
        if s["status"] == "closed":
            raise ApiError(409, "session_closed", "the session has ended")
        if s["bytes"] + len(raw) > MAX_RECORDING_BYTES:
            await self._close(s, "recording_limit", actor_type="system", actor_id="limit", request_id="limit")
            raise ApiError(409, "session_closed", "the session reached its recording limit")
        seq = s["in_seq"] + 1
        now = self.clock.now()
        signed = self.commands._sign({"v": 1, "type": "hachiman.shell.input", "session_id": sid, "device_id": s["device_id"],
                                      "seq": seq, "kind": kind, **payload, "issued_at": now})
        try:
            async with self.db.atomic():
                # Unique (session, direction, seq) plus the guarded update serialise concurrent senders.
                await self.db.insert("shell_chunks", {"session_id": sid, "direction": "in", "seq": seq, "kind": kind,
                                                       "data": payload["data"], "envelope": signed, "created_at": now})
                await self.db.table("shell_sessions").where("id", sid).where("in_seq", seq - 1).update({"in_seq": seq, "bytes": s["bytes"] + len(raw)})
        except ConstraintViolation:
            raise ApiError(409, "conflict", "another input was sent at the same moment; retry") from None
        return {"seq": seq}

    async def close(self, sid: str, *, actor_id: str, request_id: str) -> dict[str, Any]:
        s = await self._session(sid)
        if s["status"] != "closed":
            await self._close(s, "closed_by_admin", actor_type="human", actor_id=actor_id, request_id=request_id)
        return self.view(await self._session(sid))

    async def _poll(self, sid: str, direction: str, after: int, wait: float, *, device_id: str | None = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        deadline = asyncio.get_event_loop().time() + wait
        while True:
            s = await self._session(sid)
            if device_id is not None and s["device_id"] != device_id:
                raise not_found()
            cols = ["seq", "kind", "data", "envelope", "created_at"]
            rows = list(await self.db.table("shell_chunks").select(*cols).where("session_id", sid).where("direction", direction)
                        .where("seq", ">", after).order_by("seq").limit(PAGE).get())
            if rows or s["status"] == "closed" or asyncio.get_event_loop().time() >= deadline:
                return rows, s
            await asyncio.sleep(POLL_INTERVAL)

    async def output(self, sid: str, params: dict[str, Any]) -> dict[str, Any]:
        rows, s = await self._poll(sid, "out", _after(params), _wait(params))
        return {"items": [{"seq": r["seq"], "kind": r["kind"], "data": r["data"] or ""} for r in rows], "status": s["status"],
                "close_reason": s["close_reason"]}

    async def transcript(self, sid: str, params: dict[str, Any]) -> dict[str, Any]:
        if params:
            raise ApiError(400, "invalid_parameter", "unsupported parameter")
        await self._session(sid)
        rows = list(await self.db.table("shell_chunks").select("direction", "seq", "kind", "data", "created_at").where("session_id", sid)
                    .order_by("created_at").order_by("direction").order_by("seq").limit(2000).get())
        return {"items": [{"direction": r["direction"], "seq": r["seq"], "kind": r["kind"], "data": r["data"] or "", "at": r["created_at"]}
                          for r in rows if r["kind"] in ("data", "eof")]}

    # ------------------------------------------------------------ device

    async def device_input(self, device: dict[str, Any], sid: str, params: dict[str, Any]) -> dict[str, Any]:
        rows, s = await self._poll(sid, "in", _after(params), _wait(params), device_id=device["id"])
        if s["status"] == "pending":
            await self.db.table("shell_sessions").where("id", sid).where("status", "pending").update({"status": "active", "started_at": self.clock.now()})
        return {"items": [json.loads(r["envelope"]) for r in rows], "closed": s["status"] == "closed"}

    async def device_output(self, device: dict[str, Any], sid: str, body: Any) -> dict[str, Any]:
        if not isinstance(body, dict) or not {"seq", "data"} <= set(body) or set(body) - {"seq", "data", "eof", "exit_code"}:
            raise schema_error("body must contain seq and data and may contain eof and exit_code")
        seq = body["seq"]
        if type(seq) is not int or seq < 1:
            raise schema_error("seq must be a positive integer")
        raw = _b64(body["data"], MAX_OUTPUT_BYTES)
        eof = body.get("eof", False) is True
        s = await self._session(sid)
        if s["device_id"] != device["id"]:
            raise not_found()
        if seq <= s["out_seq"]:
            return {"seq": seq}  # retry of a chunk we already have
        if seq != s["out_seq"] + 1:
            raise ApiError(409, "sequence_gap", f"expected output seq {s['out_seq'] + 1}")
        if s["status"] == "closed":
            raise ApiError(409, "session_closed", "the session has ended")
        now = self.clock.now()
        try:
            async with self.db.atomic():
                await self.db.insert("shell_chunks", {"session_id": sid, "direction": "out", "seq": seq, "kind": "eof" if eof else "data",
                                                       "data": base64.b64encode(raw).decode() if raw else None, "envelope": None, "created_at": now})
                await self.db.table("shell_sessions").where("id", sid).where("out_seq", seq - 1).update(
                    {"out_seq": seq, "bytes": s["bytes"] + len(raw), "status": "active", "started_at": s["started_at"] or now})
        except ConstraintViolation:
            return {"seq": seq}
        if eof:
            await self._close(s, "shell_exited", actor_type="device", actor_id=device["id"], request_id="device")
        elif s["bytes"] + len(raw) > MAX_RECORDING_BYTES:
            await self._close(s, "recording_limit", actor_type="system", actor_id="limit", request_id="limit")
        return {"seq": seq}


__all__ = ["ShellService", "canonical"]
