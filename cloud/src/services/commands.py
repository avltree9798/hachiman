"""Signed response actions (console -> device).

The Worker signs each command with a dedicated Ed25519 key held only as a
Worker secret (never in D1). The device pins the public key and verifies every
envelope itself: its own device ID, the deployment, a short validity window,
replay (command IDs are single-use) and the parameters. A database-only
compromise therefore cannot forge commands.

Envelope: {"key_id", "payload": base64(exact signed bytes), "signature": base64}.
"""

from __future__ import annotations

import base64
import json
import re
from datetime import timedelta
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from common import ApiError, Clock, bounded_str, fmt, is_uuid, new_id, not_found, schema_error
from db import Database
from repositories import audit
from services.alerts import decode_cursor, keyset_page, parse_limit

TTL = timedelta(minutes=10)
POLL_LIMIT = 5
MAX_FAN_OUT = 50
MAX_OUTPUT_BYTES = 256 * 1024  # a full process list fits; D1 rows stay well under their limit
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
# Same rule as the Mac (ActionValidation.isLaunchdPlistPath).
LAUNCHD_PLIST_RE = re.compile(r"(/Library/Launch(Daemons|Agents)|/Users/[^/\x00]{1,255}/Library/LaunchAgents)/[^/\x00]{1,255}\.plist\Z")
# Never touched by quarantine, even if asked (the device enforces the same list).
PROTECTED_PREFIXES = ("/System/", "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/",
                      "/private/var/db/", "/Library/Apple/", "/Library/Application Support/Hachiman/",
                      "/Applications/Hachiman.app/")
RESULT_STATES = {"succeeded", "failed", "rejected"}
LIST_COLUMNS = ["id", "device_id", "group_id", "action", "params_json", "reason", "issued_by", "status", "created_at",
                "not_after", "delivered_at", "completed_at", "result_json"]


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _int(v: Any, lo: int, hi: int, name: str) -> int:
    if type(v) is not int or not lo <= v <= hi:
        raise schema_error(f"{name} must be an integer in [{lo}, {hi}]")
    return v


def validate_params(action: Any, params: Any) -> dict[str, Any]:
    if not isinstance(params, dict):
        raise schema_error("params must be an object")
    if action in ("collect_diagnostics", "isolate", "release", "collect_processes", "collect_software", "collect_network", "collect_forensics", "scan_files"):
        if params:
            raise schema_error(f"{action} takes no parameters")
        return {}
    if action == "kill_process":
        if set(params) != {"pid", "start_time"}:
            raise schema_error("kill_process needs pid and start_time")
        # pid 1 (launchd) is never a target; start_time pins the exact process instance.
        return {"pid": _int(params["pid"], 2, 99_999, "pid"), "start_time": _int(params["start_time"], 1, 2**62, "start_time")}
    if action == "kill_process_tree":
        if set(params) != {"pid", "start_time"}:
            raise schema_error("kill_process_tree needs pid and start_time")
        return {"pid": _int(params["pid"], 2, 99_999, "pid"), "start_time": _int(params["start_time"], 1, 2**62, "start_time")}
    if action == "remove_persistence":
        if set(params) != {"path", "sha256"}:
            raise schema_error("remove_persistence needs path and sha256 (of the plist)")
        path, sha = params["path"], params["sha256"]
        if not isinstance(path, str) or not LAUNCHD_PLIST_RE.match(path) or "/../" in path or "/./" in path:
            raise schema_error("path must be a plist directly in /Library/LaunchDaemons, /Library/LaunchAgents or ~/Library/LaunchAgents")
        if not isinstance(sha, str) or not SHA256_RE.match(sha):
            raise schema_error("sha256 must be 64 lowercase hex characters")
        return {"path": path, "sha256": sha}
    if action == "quarantine_file":
        if set(params) != {"path", "sha256"}:
            raise schema_error("quarantine_file needs path and sha256")
        path = bounded_str(params["path"], "path", 1024)
        assert path is not None
        parts = path.split("/")
        if not path.startswith("/") or "\x00" in path or ".." in parts or "." in parts[1:] or "//" in path:
            raise schema_error("path must be a normalised absolute path")
        if path.startswith(PROTECTED_PREFIXES):
            raise schema_error("path is in a protected system location")
        sha = params["sha256"]
        if not isinstance(sha, str) or not SHA256_RE.match(sha):
            raise schema_error("sha256 must be 64 lowercase hex characters")
        return {"path": path, "sha256": sha}
    if action == "contain_executable":
        if set(params) != {"sha256", "quarantine"} or not isinstance(params["quarantine"], bool):
            raise schema_error("contain_executable needs sha256 and quarantine (true/false)")
        sha = params["sha256"]
        if not isinstance(sha, str) or not SHA256_RE.match(sha):
            raise schema_error("sha256 must be 64 lowercase hex characters")
        return {"sha256": sha, "quarantine": params["quarantine"]}
    if action == "hunt":
        if set(params) != {"type", "value"} or not isinstance(params["type"], str) or not isinstance(params["value"], str):
            raise schema_error("hunt needs type and value")
        t, v = params["type"], params["value"]
        ok = {
            "sha256": lambda: bool(SHA256_RE.match(v)),
            "bundle_id": lambda: 1 <= len(v) <= 255 and all(32 < ord(c) < 127 for c in v),
            "persistence_label": lambda: 1 <= len(v) <= 255 and all(32 < ord(c) < 127 for c in v),
            "path": lambda: v.startswith("/") and len(v) <= 1024 and "\x00" not in v and ".." not in v.split("/"),
        }.get(t)
        if ok is None or not ok():
            raise schema_error("hunt type must be sha256, bundle_id, persistence_label or path, with a valid value")
        return {"type": t, "value": v}
    if action == "shell_open":
        if set(params) != {"session_id", "max_seconds"} or not is_uuid(params["session_id"]):
            raise schema_error("shell_open needs session_id and max_seconds")
        return {"session_id": params["session_id"], "max_seconds": _int(params["max_seconds"], 60, 1800, "max_seconds")}
    if action == "update_agent":
        from services.agent_updates import validate_update_params
        return validate_update_params(params)
    raise schema_error("unsupported action")


class CommandService:
    def __init__(self, db: Database, clock: Clock, *, deployment_id: str, key_id: str | None, seed: bytes | None) -> None:
        if not key_id or not seed or len(seed) != 32:
            raise ApiError(503, "action_channel_not_configured", "the response-action signing key is not configured")
        self.db = db
        self.clock = clock
        self.deployment_id = deployment_id
        self.key_id = key_id
        self._key = Ed25519PrivateKey.from_private_bytes(seed)

    def public_key(self) -> dict[str, str]:
        return {"key_id": self.key_id, "public_key": base64.b64encode(self._key.public_key().public_bytes_raw()).decode(),
                "deployment_id": self.deployment_id}

    def sign_config(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Device policy uses the same pinned key; its payload type differs, so a
        policy can never be replayed as a command or vice versa."""
        assert payload.get("type") == "hachiman.config"
        return json.loads(self._sign(payload))

    def sign_list(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Content lists for devices (ad rules, malicious hosts). Distinct payload types,
        so a list can never be accepted as a command or a policy."""
        assert payload.get("type") in ("hachiman.list", "hachiman.threat_page", "hachiman.malware_page")
        return json.loads(self._sign(payload))

    def _sign(self, payload: dict[str, Any]) -> str:
        raw = canonical(payload)
        return json.dumps({
            "key_id": self.key_id,
            "payload": base64.b64encode(raw).decode(),
            "signature": base64.b64encode(self._key.sign(raw)).decode(),
        }, separators=(",", ":"))

    @staticmethod
    def _body(body: Any) -> tuple[str, dict[str, Any], str | None]:
        if not isinstance(body, dict) or set(body) - {"action", "params", "reason"} or "action" not in body:
            raise schema_error("body must contain action and may contain params and reason")
        action = body["action"]
        if action in ("shell_open", "update_agent"):
            # Only via their own routes: live shell enforces policy, step-up and recording;
            # agent updates take their parameters from a registered release.
            raise schema_error("unsupported action")
        params = validate_params(action, body.get("params", {}))
        reason = bounded_str(body.get("reason"), "reason", 256, required=False) or None
        return action, params, reason

    def _row(self, device_id: str, action: str, params: dict[str, Any], reason: str | None, issuer: str, group_id: str | None,
             hunt_id: str | None = None) -> dict[str, Any]:
        now = self.clock.now_dt()
        cid = new_id()
        payload = {
            "v": 1, "type": "hachiman.command", "command_id": cid, "deployment_id": self.deployment_id, "device_id": device_id,
            "action": action, "params": params, "reason": reason, "issued_at": fmt(now), "not_after": fmt(now + TTL), "issuer": issuer,
        }
        return {
            "id": cid, "device_id": device_id, "group_id": group_id, "action": action, "params_json": json.dumps(params, sort_keys=True),
            "reason": reason, "issued_by": issuer, "envelope": self._sign(payload), "status": "pending",
            "created_at": fmt(now), "not_after": fmt(now + TTL), "delivered_at": None, "completed_at": None, "result_json": None,
            **({"hunt_id": hunt_id} if hunt_id else {}),
        }

    async def issue(self, device_id: str, body: Any, *, actor_id: str, request_id: str) -> dict[str, Any]:
        action, params, reason = self._body(body)
        if not is_uuid(device_id):
            raise not_found()
        device = await self.db.table("devices").select("id", "platform", "status").where("id", device_id).first()
        if device is None:
            raise not_found()
        if device["status"] != "active":
            raise ApiError(409, "device_revoked", "the device is revoked")
        if device["platform"] != "macos":
            raise ApiError(422, "unsupported_platform", "response actions are available for macOS devices")
        row = self._row(device_id, action, params, reason, actor_id, None)
        async with self.db.atomic():
            await self.db.insert("device_commands", row)
            await audit.record(self.db, actor_type="human", actor_id=actor_id, action="action.issue", target_id=device_id,
                               outcome="success", request_id=request_id, created_at=row["created_at"],
                               detail=json.dumps({"command": row["id"], "action": action, "params": params})[:512])
        return self._view(row)

    async def issue_automated(self, device_id: str, action: str, params: dict[str, Any], *, reason: str, request_id: str) -> dict[str, Any]:
        """Issued by policy automation (no human session); signed and audited like any other command."""
        params = validate_params(action, params)
        row = self._row(device_id, action, params, reason[:256], "automation", None)
        async with self.db.atomic():
            await self.db.insert("device_commands", row)
            await audit.record(self.db, actor_type="system", actor_id="automation", action="action.auto_issue", target_id=device_id,
                               outcome="success", request_id=request_id, created_at=row["created_at"],
                               detail=json.dumps({"command": row["id"], "action": action, "params": params})[:512])
        return self._view(row)

    async def issue_to_group(self, group_id: str, body: Any, *, actor_id: str, request_id: str) -> dict[str, Any]:
        action, params, reason = self._body(body)
        if not is_uuid(group_id) or await self.db.table("device_groups").select("id").where("id", group_id).first() is None:
            raise not_found()
        members = list(await self.db.table("devices").select("id", "platform").where("group_id", group_id)
                       .where("status", "active").limit(MAX_FAN_OUT + 1).get())
        if len(members) > MAX_FAN_OUT:
            raise ApiError(422, "group_too_large", f"group actions are limited to {MAX_FAN_OUT} active devices")
        targets = [m["id"] for m in members if m["platform"] == "macos"]
        rows = [self._row(d, action, params, reason, actor_id, group_id) for d in targets]
        if rows:
            async with self.db.atomic():
                for r in rows:
                    await self.db.insert("device_commands", r)
                await audit.record(self.db, actor_type="human", actor_id=actor_id, action="action.issue_group", target_id=group_id,
                                   outcome="success", request_id=request_id, created_at=self.clock.now(),
                                   detail=json.dumps({"action": action, "devices": len(rows)}))
        return {"issued": len(rows), "skipped_unsupported": len(members) - len(rows), "items": [self._view(r) for r in rows]}

    def _view(self, row: dict[str, Any]) -> dict[str, Any]:
        status = row["status"]
        if status == "pending" and row["not_after"] <= self.clock.now():
            status = "expired"
        result = json.loads(row["result_json"]) if row.get("result_json") else None
        return {
            "id": row["id"], "device_id": row["device_id"], "group_id": row.get("group_id"), "action": row["action"],
            "params": json.loads(row["params_json"]), "reason": row.get("reason"), "issued_by": row["issued_by"], "status": status,
            "created_at": row["created_at"], "not_after": row["not_after"], "delivered_at": row.get("delivered_at"),
            "completed_at": row.get("completed_at"), "result": result,
        }

    async def get(self, command_id: str) -> dict[str, Any]:
        if not is_uuid(command_id):
            raise not_found()
        row = await self.db.table("device_commands").select(*LIST_COLUMNS).where("id", command_id).first()
        if row is None:
            raise not_found()
        return self._view(row)

    async def list_for_device(self, device_id: str, params: dict[str, Any]) -> dict[str, Any]:
        if set(params) - {"limit", "cursor"}:
            raise ApiError(400, "invalid_parameter", "unsupported parameter")
        if not is_uuid(device_id):
            raise not_found()
        limit = parse_limit(params.get("limit"))
        cursor = params.get("cursor")
        if cursor is not None:
            decode_cursor(cursor)
        rows, nxt = await keyset_page(lambda: self.db.table("device_commands").select(*LIST_COLUMNS).where("device_id", device_id),
                                      limit, cursor, "created_at")
        return {"items": [self._view(r) for r in rows], "next_cursor": nxt}

    async def cancel(self, command_id: str, *, actor_id: str, request_id: str) -> dict[str, Any]:
        cmd = await self.get(command_id)
        if cmd["status"] != "pending":
            raise ApiError(409, "not_cancellable", "only commands not yet delivered can be cancelled")
        now = self.clock.now()
        async with self.db.atomic():
            # Guarded: a concurrent delivery wins and the cancel changes nothing.
            await self.db.table("device_commands").where("id", command_id).where("status", "pending").update({"status": "cancelled", "completed_at": now})
            await audit.record(self.db, actor_type="human", actor_id=actor_id, action="action.cancel", target_id=command_id,
                               outcome="success", request_id=request_id, created_at=now)
        cmd = await self.get(command_id)
        if cmd["status"] != "cancelled":
            raise ApiError(409, "not_cancellable", "the command was delivered before it could be cancelled")
        return cmd

    # ---------------------------------------------------------------- device side

    async def poll(self, device: dict[str, Any]) -> dict[str, Any]:
        now = self.clock.now()
        await self.db.table("device_commands").where("device_id", device["id"]).where("status", "pending").where("not_after", "<=", now).update({"status": "expired"})
        rows = list(await self.db.table("device_commands").select("id", "envelope").where("device_id", device["id"])
                    .where("status", "pending").order_by("created_at").limit(POLL_LIMIT).get())
        if not rows:
            return {"items": []}
        async with self.db.atomic():
            for r in rows:
                await self.db.table("device_commands").where("id", r["id"]).where("status", "pending").update({"status": "delivered", "delivered_at": now})
        # Re-read: only commands this poll actually moved to delivered (a concurrent cancel wins).
        delivered = list(await self.db.table("device_commands").select("id", "envelope").where("device_id", device["id"])
                         .where("status", "delivered").where("delivered_at", now).limit(POLL_LIMIT).get())
        ids = {r["id"] for r in rows}
        return {"items": [json.loads(r["envelope"]) for r in delivered if r["id"] in ids]}

    async def report(self, device: dict[str, Any], command_id: str, body: Any, *, request_id: str) -> dict[str, Any]:
        if not isinstance(body, dict) or set(body) - {"status", "detail", "output"} or body.get("status") not in RESULT_STATES:
            raise schema_error("body must contain status (succeeded|failed|rejected) and may contain detail and output")
        detail = bounded_str(body.get("detail"), "detail", 512, required=False)
        output = body.get("output")
        if output is not None and (not isinstance(output, dict) or len(canonical(output)) > MAX_OUTPUT_BYTES):
            raise schema_error("output must be an object of at most 32 KiB")
        result = {"status": body["status"], "detail": detail, "output": output}
        if not is_uuid(command_id):
            raise not_found()
        row = await self.db.table("device_commands").select("id", "device_id", "status", "result_json", "action").where("id", command_id).first()
        if row is None or row["device_id"] != device["id"]:
            raise not_found()  # never reveal another device's commands
        if row["status"] in RESULT_STATES:
            if row["result_json"] and json.loads(row["result_json"]) == result:
                return {"id": command_id, "status": row["status"]}
            raise ApiError(409, "already_reported", "a different result was already recorded")
        if row["status"] != "delivered":
            raise ApiError(409, "not_delivered", "the command has not been delivered to this device")
        now = self.clock.now()
        async with self.db.atomic():
            await self.db.table("device_commands").where("id", command_id).where("status", "delivered").update(
                {"status": body["status"], "completed_at": now, "result_json": json.dumps(result, sort_keys=True)})
            await audit.record(self.db, actor_type="device", actor_id=device["id"], action="action.result", target_id=command_id,
                               outcome=body["status"], request_id=request_id, created_at=now, detail=(detail or None))
        return {"id": command_id, "status": body["status"], "action": row["action"], "output": output}
