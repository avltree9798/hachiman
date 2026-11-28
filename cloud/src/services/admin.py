"""Memberships (RBAC), device inventory and audit listing (REQ-CLD-011/014/026)."""

from __future__ import annotations

import json
from typing import Any

from common import ApiError, Clock, bounded_str, forbidden, is_uuid, new_id, not_found, schema_error
from db import ConstraintViolation, Database
from repositories import audit
from services.alerts import decode_cursor, keyset_page, parse_limit
from services.groups import GroupService, group_filter
from services.ingestion import derive_status

ROLES = {"admin", "analyst", "viewer"}
DEVICE_COLUMNS = [
    "id", "label", "platform", "os_version", "agent_version", "status", "last_seen_at", "policy_version",
    "protection_status", "protection_reason", "fda_state", "fda_reported_verified_at", "fda_valid_until",
    "connectivity", "created_at", "group_id", "integrity_state", "integrity_reason",
]


class AdminService:
    def __init__(
        self, db: Database, clock: Clock, *, bootstrap_subject: str | None, bootstrap_email: str | None = None, email_trusted: bool = False
    ) -> None:
        self.db = db
        self.clock = clock
        self.bootstrap_subject = bootstrap_subject or None
        self.bootstrap_email = bootstrap_email.strip().lower() if bootstrap_email else None
        # Cloudflare Access only issues tokens for IdP-verified identities. For a
        # generic OIDC issuer the token must carry email_verified: true.
        self.email_trusted = email_trusted

    def _verified_email(self, claims: dict[str, Any]) -> str | None:
        email = claims.get("email")
        if not isinstance(email, str) or not email or len(email) > 320:
            return None
        if not (self.email_trusted or claims.get("email_verified") is True):
            return None
        return email.strip().lower()

    async def _bootstrap_allowed(self, claims: dict[str, Any]) -> bool:
        if self.bootstrap_subject is not None and claims["sub"] == self.bootstrap_subject:
            return True
        if self.bootstrap_email is not None and self._verified_email(claims) == self.bootstrap_email:
            # One-time: once a membership exists for this email it is bound to that
            # subject, so a different identity presenting the same email gets nothing.
            existing = await self.db.table("memberships").select("id").where("email", self.bootstrap_email).first()
            return existing is None
        return False

    async def resolve_membership(self, claims: dict[str, Any], *, request_id: str) -> dict[str, Any]:
        """Maps a verified identity to a membership. There is no open signup.
        Only the explicitly configured bootstrap subject is auto-provisioned as admin."""
        sub = claims["sub"]
        row = await self.db.table("memberships").where("oidc_subject", sub).first()
        if row is None and await self._bootstrap_allowed(claims):
            row = {
                "id": new_id(),
                "oidc_subject": sub,
                "email": self._verified_email(claims),
                "role": "admin",
                "enabled": True,
                "created_at": self.clock.now(),
            }
            try:
                async with self.db.atomic():
                    await self.db.insert("memberships", row)
                    await audit.record(
                        self.db, actor_type="system", actor_id="bootstrap", action="membership.bootstrap_admin",
                        target_id=row["id"], outcome="success", request_id=request_id, created_at=row["created_at"],
                    )
            except ConstraintViolation:
                row = await self.db.table("memberships").where("oidc_subject", sub).first()
        if row is None or not row["enabled"]:
            raise forbidden()
        return row

    async def list_memberships(self) -> dict[str, Any]:
        rows = await self.db.table("memberships").select("id", "oidc_subject", "email", "role", "enabled", "created_at").limit(500).get()
        return {"items": list(rows)}

    async def create_membership(self, body: Any, *, actor_id: str, request_id: str) -> dict[str, Any]:
        if not isinstance(body, dict) or set(body) - {"oidc_subject", "email", "role"}:
            raise schema_error("invalid membership")
        sub = bounded_str(body.get("oidc_subject"), "oidc_subject", 255)
        email = bounded_str(body.get("email"), "email", 320, required=False)
        email = email.strip().lower() if email else None
        role = body.get("role")
        if role not in ROLES:
            raise schema_error("invalid role")
        row = {"id": new_id(), "oidc_subject": sub, "email": email, "role": role, "enabled": True, "created_at": self.clock.now()}
        try:
            async with self.db.atomic():
                await self.db.insert("memberships", row)
                await audit.record(
                    self.db, actor_type="human", actor_id=actor_id, action="membership.create", target_id=row["id"],
                    outcome="success", request_id=request_id, created_at=row["created_at"], detail=f"role={role}",
                )
        except ConstraintViolation:
            raise ApiError(409, "conflict", "membership already exists") from None
        return row

    async def update_membership(self, membership_id: str, body: Any, *, actor_id: str, request_id: str) -> dict[str, Any]:
        if not isinstance(body, dict) or not body or set(body) - {"role", "enabled"}:
            raise schema_error("body may contain role and enabled")
        if not is_uuid(membership_id):
            raise not_found()
        row = await self.db.table("memberships").where("id", membership_id).first()
        if row is None:
            raise not_found()
        update: dict[str, Any] = {}
        if "role" in body:
            if body["role"] not in ROLES:
                raise schema_error("invalid role")
            update["role"] = body["role"]
        if "enabled" in body:
            if not isinstance(body["enabled"], bool):
                raise schema_error("enabled must be bool")
            update["enabled"] = body["enabled"]
        demoting = row["role"] == "admin" and (update.get("role", "admin") != "admin" or update.get("enabled") is False)
        if demoting:
            admins = list(await self.db.table("memberships").select("id").where("role", "admin").where("enabled", True).limit(2).get())
            if len(admins) <= 1:
                raise ApiError(409, "last_admin", "cannot remove the last enabled admin")
        await self.db.table("memberships").where("id", membership_id).update(update)
        await audit.record(
            self.db, actor_type="human", actor_id=actor_id, action="membership.update", target_id=membership_id,
            outcome="success", request_id=request_id, created_at=self.clock.now(), detail=json.dumps(update, sort_keys=True),
        )
        return {**row, **update}

    def _decorate(self, d: dict[str, Any], groups: dict[str, str]) -> dict[str, Any]:
        gid = d.pop("group_id", None)
        group = {"id": gid, "name": groups[gid]} if gid in groups else None
        return {**d, **derive_status(d, now=self.clock.now()), "group": group}

    async def list_devices(self, params: dict[str, Any]) -> dict[str, Any]:
        if set(params) - {"status", "platform", "group_id", "limit", "cursor"}:
            raise ApiError(400, "invalid_parameter", "unsupported parameter")
        limit = parse_limit(params.get("limit"))
        status, platform = params.get("status"), params.get("platform")
        if status is not None and status not in {"active", "revoked"}:
            raise schema_error("invalid status")
        if platform is not None and platform not in {"macos", "ios"}:
            raise schema_error("invalid platform")
        group = group_filter(params.get("group_id"))
        cursor = params.get("cursor")
        if cursor is not None:
            decode_cursor(cursor)

        def build():
            q = self.db.table("devices").select(*DEVICE_COLUMNS)
            if group is not None:
                q = q.where_null("group_id") if group == "" else q.where("group_id", group)
            if status:
                q = q.where("status", status)
            if platform:
                q = q.where("platform", platform)
            return q

        rows, nxt = await keyset_page(build, limit, cursor, "created_at")
        groups = await GroupService(self.db, self.clock).names()
        return {"items": [self._decorate(r, groups) for r in rows], "next_cursor": nxt}

    async def get_device(self, device_id: str) -> dict[str, Any]:
        if not is_uuid(device_id):
            raise not_found()
        row = await self.db.table("devices").select(*DEVICE_COLUMNS, "coverage_json", "posture_json", "push_token", "push_last_sent_at",
                                                    "push_last_result").where("id", device_id).first()
        if row is None:
            raise not_found()
        push = {"registered": row.pop("push_token") is not None, "last_sent_at": row.pop("push_last_sent_at"),
                "last_result": row.pop("push_last_result")}
        coverage = json.loads(row.pop("coverage_json") or "{}")
        posture = json.loads(row.pop("posture_json") or "null")
        # Bounded, index-backed (alerts.device_id + cloud_created_at); no evidence bodies.
        recent = list(
            await self.db.table("alerts")
            .select("id", "device_id", "rule_id", "reported_severity", "confidence", "status", "summary", "count",
                    "last_seen_at", "cloud_created_at", "cloud_created_day")
            .where("device_id", device_id)
            .order_by("cloud_created_at", "desc")
            .order_by("id", "desc")
            .limit(20)
            .get()
        )
        groups = await GroupService(self.db, self.clock).names()
        return {**self._decorate(row, groups), "coverage": coverage, "posture": posture, "recent_alerts": recent, "push": push}

    async def list_audit(self, params: dict[str, Any]) -> dict[str, Any]:
        if set(params) - {"limit", "cursor"}:
            raise ApiError(400, "invalid_parameter", "unsupported parameter")
        limit = parse_limit(params.get("limit"))
        cursor = params.get("cursor")
        if cursor is not None:
            decode_cursor(cursor)

        def build():
            return self.db.table("audit_log").select(
                "id", "actor_type", "actor_id", "action", "target_id", "outcome", "request_id", "detail", "created_at"
            )

        rows, nxt = await keyset_page(build, limit, cursor, "created_at")
        return {"items": rows, "next_cursor": nxt}
