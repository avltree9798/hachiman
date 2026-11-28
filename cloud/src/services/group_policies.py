"""Per-group policy: which endpoint rules run, severity overrides and response
options. A group's policy replaces the default for its members. Delivered to
devices signed with the response-action key (online); it can only tune rules
the device already has, never add detection logic (that is the root-signed
content channel)."""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import timedelta
from typing import Any

from common import ApiError, Clock, fmt, is_uuid, not_found, schema_error
from db import ConstraintViolation, Database
from repositories import audit
from rule_catalog_data import CATALOG_JSON

SEVERITIES = {"informational", "low", "medium", "high", "critical"}
DEFAULT_SETTINGS: dict[str, Any] = {"disabled_rules": [], "severity_overrides": {}, "allow_live_shell": False,
                                    "blocked_domains": [], "blocked_ips": [], "auto_response": {}}
AUTO_RESPONSES = {"contain", "contain_and_quarantine"}
MAX_BLOCKED = 1000
DOMAIN_RE = re.compile(r"(?=.{1,253}\Z)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\Z")
SETTING_KEYS = set(DEFAULT_SETTINGS)
CONFIG_TTL = timedelta(days=7)
_CATALOG: list[dict[str, Any]] = json.loads(CATALOG_JSON)["rules"]
RULE_IDS = {r["id"] for r in _CATALOG}


def validate_settings(s: Any) -> dict[str, Any]:
    if not isinstance(s, dict) or set(s) != SETTING_KEYS:
        raise schema_error(f"settings must contain exactly {sorted(SETTING_KEYS)}")
    disabled = s["disabled_rules"]
    if not isinstance(disabled, list) or len(disabled) > len(RULE_IDS) or len(set(disabled)) != len(disabled) \
            or any(not isinstance(r, str) or r not in RULE_IDS for r in disabled):
        raise schema_error("disabled_rules must be distinct rule ids from the catalog")
    overrides = s["severity_overrides"]
    if not isinstance(overrides, dict) or len(overrides) > len(RULE_IDS) \
            or any(k not in RULE_IDS or v not in SEVERITIES for k, v in overrides.items()):
        raise schema_error("severity_overrides must map catalog rule ids to severities")
    if not isinstance(s["allow_live_shell"], bool):
        raise schema_error("allow_live_shell must be true or false")
    domains, ips = s["blocked_domains"], s["blocked_ips"]
    if not isinstance(domains, list) or len(domains) > MAX_BLOCKED or not all(isinstance(d, str) for d in domains):
        raise schema_error(f"blocked_domains must be a list of at most {MAX_BLOCKED} domains")
    clean_domains = sorted({d.strip().lower().rstrip(".") for d in domains})
    if any(not DOMAIN_RE.match(d) for d in clean_domains):
        raise schema_error("blocked_domains contains an invalid domain")
    if not isinstance(ips, list) or len(ips) > MAX_BLOCKED or not all(isinstance(i, str) for i in ips):
        raise schema_error(f"blocked_ips must be a list of at most {MAX_BLOCKED} addresses")
    try:
        clean_ips = sorted({str(ipaddress.ip_address(i.strip())) for i in ips})
    except ValueError:
        raise schema_error("blocked_ips contains an invalid address") from None
    auto = s["auto_response"]
    macos_rules = {r["id"] for r in _CATALOG if "macos" in r["platforms"]}
    if not isinstance(auto, dict) or any(k not in macos_rules or v not in AUTO_RESPONSES for k, v in auto.items()):
        raise schema_error("auto_response maps macOS rule ids to contain or contain_and_quarantine")
    return {"disabled_rules": sorted(disabled), "severity_overrides": dict(sorted(overrides.items())), "allow_live_shell": s["allow_live_shell"],
            "blocked_domains": clean_domains, "blocked_ips": clean_ips, "auto_response": dict(sorted(auto.items()))}


class GroupPolicyService:
    def __init__(self, db: Database, clock: Clock) -> None:
        self.db = db
        self.clock = clock

    @staticmethod
    def catalog() -> dict[str, Any]:
        return {"items": _CATALOG}

    async def list(self) -> dict[str, Any]:
        rows = {r["scope"]: r for r in await self.db.table("group_policies").select("scope", "settings_json", "version", "updated_at").limit(500).get()}
        groups = await self.db.table("device_groups").select("id", "name").order_by("name_key").limit(500).get()
        items = [self._view("default", "All devices (default)", rows.get("default"))]
        items += [self._view(g["id"], g["name"], rows[g["id"]]) for g in groups if g["id"] in rows]
        return {"items": items, "groups": [{"id": g["id"], "name": g["name"]} for g in groups]}

    @staticmethod
    def _view(scope: str, name: str, row: dict[str, Any] | None) -> dict[str, Any]:
        if row is None:
            return {"scope": scope, "name": name, "settings": DEFAULT_SETTINGS, "version": 0, "updated_at": None}
        return {"scope": scope, "name": name, "settings": json.loads(row["settings_json"]), "version": row["version"], "updated_at": row["updated_at"]}

    async def update(self, scope: str, body: Any, *, actor_id: str, request_id: str) -> dict[str, Any]:
        if not isinstance(body, dict) or set(body) != {"settings", "expected_version"} or type(body["expected_version"]) is not int:
            raise schema_error("body must contain settings and expected_version")
        if scope != "default":
            if not is_uuid(scope) or await self.db.table("device_groups").select("id").where("id", scope).first() is None:
                raise not_found()
        settings = validate_settings(body["settings"])
        expected = body["expected_version"]
        now = self.clock.now()
        row = await self.db.table("group_policies").select("version").where("scope", scope).first()
        current = row["version"] if row else 0
        if current != expected:
            raise ApiError(409, "version_conflict", "the policy changed since you loaded it")
        values = {"settings_json": json.dumps(settings, sort_keys=True), "version": current + 1, "updated_by": actor_id, "updated_at": now}
        try:
            async with self.db.atomic():
                if row is None:
                    await self.db.insert("group_policies", {"scope": scope, **values})
                else:
                    # Guarded by the version we read: a concurrent writer makes this a no-op.
                    await self.db.table("group_policies").where("scope", scope).where("version", current).update(values)
                await audit.record(self.db, actor_type="human", actor_id=actor_id, action="policy.update", target_id=scope,
                                   outcome="success", request_id=request_id, created_at=now,
                                   detail=json.dumps({"version": current + 1, **settings}, sort_keys=True)[:512])
        except ConstraintViolation:
            raise ApiError(409, "version_conflict", "the policy changed since you loaded it") from None
        after = await self.db.table("group_policies").select("version", "settings_json").where("scope", scope).first()
        if after is None or after["version"] != current + 1 or json.loads(after["settings_json"]) != settings:
            raise ApiError(409, "version_conflict", "the policy changed since you loaded it")
        return {"scope": scope, "settings": settings, "version": current + 1, "updated_at": now}

    async def effective_payload(self, device: dict[str, Any], *, deployment_id: str) -> dict[str, Any]:
        row = None
        scope = "default"
        if device.get("group_id"):
            row = await self.db.table("group_policies").select("scope", "settings_json", "version").where("scope", device["group_id"]).first()
            if row is not None:
                scope = device["group_id"]
        if row is None:
            row = await self.db.table("group_policies").select("scope", "settings_json", "version").where("scope", "default").first()
        settings = json.loads(row["settings_json"]) if row else DEFAULT_SETTINGS
        now = self.clock.now_dt()
        return {
            "v": 1, "type": "hachiman.config", "deployment_id": deployment_id, "device_id": device["id"], "scope": scope,
            "version": row["version"] if row else 0, "settings": settings, "issued_at": fmt(now), "not_after": fmt(now + CONFIG_TTL),
        }
