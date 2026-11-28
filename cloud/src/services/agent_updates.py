"""Mac agent self-update, coordinated by the console.

Releases live in the private R2 bucket (binding RELEASES):
  agent/hachiman-agent-VERSION.tar.gz   the signed agent
  agent/hachiman-agent-VERSION.json     {"version", "sha256", "size", ...} written by the release workflow
An admin registers a version (the console copies size and SHA-256 from the
manifest after checking the archive's stored size) and sends signed
`update_agent` commands. Macs download through the console with their device
credential, and each Mac's root responder verifies the archive, the binaries'
code signatures (this team), their signed versions (strictly newer) and the
rule bundle's pinned hash before installing. Whoever can write to the bucket or
the console still can't make a Mac run code the team didn't sign.
"""

from __future__ import annotations

import re
from datetime import timedelta
from typing import Any

from common import ApiError, Clock, fmt, is_uuid, not_found, schema_error
from db import Database
from repositories import audit

VERSION_RE = re.compile(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}\Z")
TOKEN = r"[A-Za-z0-9._-]+"
MAX_BYTES = 100 << 20
MAX_TARGETS = 50
AUTO_PER_TICK = 10  # cron statements are shared with the other jobs (D1 Free: 50 per invocation)
RETRY_AFTER = timedelta(hours=6)


def parse_version(v: Any) -> tuple[int, int, int] | None:
    if not isinstance(v, str) or not VERSION_RE.match(v):
        return None
    a, b, c = (int(x) for x in v.split("."))
    return a, b, c


def archive_key(version: str) -> str:
    return f"agent/hachiman-agent-{version}.tar.gz"


def manifest_key(version: str) -> str:
    return f"agent/hachiman-agent-{version}.json"


KEY_RE = re.compile(r"agent/hachiman-agent-([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})\.tar\.gz\Z")


def validate_update_params(params: Any) -> dict[str, Any]:
    """The signed command carries no URL: Macs fetch releases only from their own console."""
    if not isinstance(params, dict) or set(params) != {"version", "sha256", "size"}:
        raise schema_error("update_agent needs version, sha256 and size")
    v, sha, size = params["version"], params["sha256"], params["size"]
    if parse_version(v) is None:
        raise schema_error("version must be MAJOR.MINOR.PATCH")
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise schema_error("sha256 must be 64 lowercase hex characters")
    if type(size) is not int or not 1 <= size <= MAX_BYTES:
        raise schema_error(f"size must be 1..{MAX_BYTES} bytes")
    return {"version": v, "sha256": sha, "size": size}


class AgentUpdateService:
    def __init__(self, db: Database, clock: Clock, commands: Any, store: Any = None) -> None:
        # commands: CommandService (signs); store: the R2 release bucket (manifest / size / versions)
        self.db, self.clock, self.commands, self.store = db, clock, commands, store

    def _store(self) -> Any:
        if self.store is None:
            raise ApiError(503, "releases_not_configured", "the R2 release bucket (RELEASES) isn't bound to this Worker")
        return self.store

    async def overview(self) -> dict[str, Any]:
        releases = list(await self.db.table("agent_releases").select("version", "sha256", "size", "created_at").get())
        releases.sort(key=lambda r: parse_version(r["version"]) or (0, 0, 0), reverse=True)
        cfg = await self.db.table("agent_update_config").where("id", "default").first()
        macs = list(await self.db.table("devices").select("agent_version").where("platform", "macos").where("status", "active").get())
        versions: dict[str, int] = {}
        for m in macs:
            versions[m["agent_version"]] = versions.get(m["agent_version"], 0) + 1
        registered = {r["version"] for r in releases}
        available: list[str] = []
        if self.store is not None:
            try:
                keys = await self.store.keys("agent/")
            except Exception:
                keys = []
            available = sorted({m.group(1) for k in keys if (m := KEY_RE.match(k))} - registered,
                               key=lambda v: parse_version(v) or (0, 0, 0), reverse=True)[:20]
        return {"releases": releases[:20], "available": available, "auto_update": bool(cfg and cfg["auto_update"]),
                "target_version": cfg and cfg["target_version"], "fleet_versions": versions, "bucket_configured": self.store is not None}

    async def register(self, body: Any, *, actor_id: str, request_id: str) -> dict[str, Any]:
        """Registers a version uploaded to R2. Size and SHA-256 come from the release
        workflow's manifest; the stored archive's size must agree."""
        if not isinstance(body, dict) or set(body) != {"version"} or parse_version(body["version"]) is None:
            raise schema_error("body must be {\"version\": \"MAJOR.MINOR.PATCH\"}")
        version = body["version"]
        store = self._store()
        if await self.db.table("agent_releases").select("version").where("version", version).first() is not None:
            raise ApiError(409, "release_exists", "that version is already registered")
        manifest = await store.manifest(manifest_key(version))
        if not isinstance(manifest, dict) or manifest.get("version") != version:
            raise ApiError(404, "release_not_uploaded", f"no manifest for {version} in the release bucket")
        params = validate_update_params({k: manifest.get(k) for k in ("version", "sha256", "size")})
        if await store.size(archive_key(version)) != params["size"]:
            raise ApiError(409, "release_size_mismatch", "the archive in the bucket doesn't match its manifest")
        now = self.clock.now()
        async with self.db.atomic():
            await self.db.insert("agent_releases", {**params, "url": archive_key(version), "created_by": actor_id, "created_at": now})
            await audit.record(self.db, actor_type="human", actor_id=actor_id, action="agent_release.register", target_id=None,
                               outcome="success", request_id=request_id, created_at=now, detail=version)
        return {**params, "created_at": now}

    async def device_archive(self, device: dict[str, Any], version: str) -> tuple[str, int]:
        """Key and size of a registered release for an enrolled Mac to download."""
        if device["platform"] != "macos":
            raise not_found()
        rel = await self._release(version)
        self._store()
        return archive_key(version), rel["size"]

    async def _release(self, version: str) -> dict[str, Any]:
        row = await self.db.table("agent_releases").select("version", "sha256", "size").where("version", version).first()
        if row is None:
            raise not_found()
        return row

    async def deploy(self, version: str, body: Any, *, actor_id: str, request_id: str) -> dict[str, Any]:
        rel = await self._release(version)
        if not isinstance(body, dict) or set(body) - {"device_id", "group_id"} or len(body) > 1:
            raise schema_error("body may contain device_id or group_id (or neither, for every Mac)")
        q = self.db.table("devices").select("id", "agent_version").where("platform", "macos").where("status", "active")
        for key in ("device_id", "group_id"):
            if key in body:
                if not is_uuid(body[key]):
                    raise schema_error(f"{key} must be a UUID")
                q = q.where("id" if key == "device_id" else "group_id", body[key])
        rows = list(await q.limit(MAX_TARGETS + 1).get())
        want = parse_version(version)
        targets = [r["id"] for r in rows[:MAX_TARGETS] if (parse_version(r["agent_version"]) or (0, 0, 0)) < want]
        cmds = [self.commands._row(d, "update_agent", rel, f"agent update to {version}", actor_id, body.get("group_id")) for d in targets]
        if cmds:
            async with self.db.atomic():
                for c in cmds:
                    await self.db.insert("device_commands", c)
                await audit.record(self.db, actor_type="human", actor_id=actor_id, action="agent_release.deploy", target_id=body.get("device_id") or body.get("group_id"),
                                   outcome="success", request_id=request_id, created_at=self.clock.now(), detail=f"{version} to {len(cmds)} Mac(s)")
        return {"issued": len(cmds), "up_to_date": len(rows[:MAX_TARGETS]) - len(targets), "over_limit": len(rows) > MAX_TARGETS}

    async def set_config(self, body: Any, *, actor_id: str, request_id: str) -> dict[str, Any]:
        if not isinstance(body, dict) or set(body) != {"auto_update", "target_version"} or not isinstance(body["auto_update"], bool):
            raise schema_error("body must contain auto_update (true/false) and target_version")
        target = body["target_version"]
        if target is not None:
            await self._release(target)  # 404 unless registered
        if body["auto_update"] and target is None:
            raise schema_error("choose a target_version to turn automatic updates on")
        now = self.clock.now()
        await self.db.table("agent_update_config").upsert(
            [{"id": "default", "auto_update": int(body["auto_update"]), "target_version": target, "updated_by": actor_id, "updated_at": now}],
            unique_by="id")
        await audit.record(self.db, actor_type="human", actor_id=actor_id, action="agent_update.configure", target_id=None, outcome="success",
                           request_id=request_id, created_at=now, detail=f"auto={body['auto_update']} target={target}")
        return {"auto_update": body["auto_update"], "target_version": target}

    async def run(self) -> dict[str, Any]:
        """Cron: send the target release to Macs still on an older version (bounded, retried every 6 hours)."""
        cfg = await self.db.table("agent_update_config").where("id", "default").first()
        if not cfg or not cfg["auto_update"] or not cfg["target_version"]:
            return {"skipped": "off"}
        rel = await self.db.table("agent_releases").select("version", "sha256", "size").where("version", cfg["target_version"]).first()
        if rel is None:
            return {"skipped": "no_release"}
        want = parse_version(rel["version"])
        macs = list(await self.db.table("devices").select("id", "agent_version").where("platform", "macos").where("status", "active")
                    .order_by("last_seen_at", "desc").limit(200).get())
        older = [m["id"] for m in macs if (parse_version(m["agent_version"]) or (0, 0, 0)) < want]
        if not older:
            return {"issued": 0}
        since = self.clock.now_dt() - RETRY_AFTER
        recent = {r["device_id"] for r in await self.db.table("device_commands").select("device_id").where("action", "update_agent")
                  .where("created_at", ">=", fmt(since)).where_in("device_id", older[:90]).get()}
        due = [d for d in older[:90] if d not in recent][:AUTO_PER_TICK]
        for d in due:
            await self.db.insert("device_commands", self.commands._row(d, "update_agent", rel, f"automatic update to {rel['version']}", "automation", None))
        return {"issued": len(due), "older": len(older)}
