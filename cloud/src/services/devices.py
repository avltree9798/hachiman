"""Enrolment, device credentials, rotation and revocation (REQ-CLD-012)."""

from __future__ import annotations

import re
from datetime import timedelta
from typing import Any

from common import (
    ApiError,
    Clock,
    bounded_str,
    constant_time_equal,
    fmt,
    new_id,
    new_token,
    not_found,
    schema_error,
    sha256_hex,
    token_well_formed,
    unauthenticated,
)
from db import ConstraintViolation, Database
from repositories import audit

ENROLMENT_PREFIX = "hme_"
CREDENTIAL_PREFIX = "hmd_"
ENROLMENT_TTL = timedelta(minutes=10)
CREDENTIAL_TTL = timedelta(days=90)
ROTATION_OVERLAP = timedelta(hours=1)
PLATFORMS = {"macos", "ios"}
VERSION_RE = re.compile(r"[0-9A-Za-z.+_-]{1,32}\Z")
OS_RE = re.compile(r"[0-9A-Za-z. ()_-]{1,64}\Z")


class DeviceService:
    def __init__(self, db: Database, clock: Clock) -> None:
        self.db = db
        self.clock = clock

    async def create_enrolment_token(self, *, creator_id: str, label: str | None, request_id: str) -> dict[str, Any]:
        label = bounded_str(label, "label", 128, required=False)
        token = new_token(ENROLMENT_PREFIX)
        now = self.clock.now_dt()
        token_id = new_id()
        expires = fmt(now + ENROLMENT_TTL)
        async with self.db.atomic():
            await self.db.insert(
                "enrolment_tokens",
                {
                    "id": token_id,
                    "token_hash": sha256_hex(token),
                    "expires_at": expires,
                    "consumed_at": None,
                    "device_id": None,
                    "creator_id": creator_id,
                    "label": label,
                    "created_at": fmt(now),
                },
            )
            await audit.record(
                self.db, actor_type="human", actor_id=creator_id, action="enrolment_token.create", target_id=token_id,
                outcome="success", request_id=request_id, created_at=fmt(now),
            )
        # The plaintext is returned once and never stored or logged.
        return {"id": token_id, "token": token, "expires_at": expires}

    async def enrol(self, token: Any, *, platform: Any, os_version: Any, agent_version: Any, request_id: str) -> dict[str, Any]:
        if not token_well_formed(token, ENROLMENT_PREFIX):
            raise unauthenticated()
        if platform not in PLATFORMS:
            raise schema_error("platform must be macos or ios")
        os_version = bounded_str(os_version, "os_version", 64, pattern=OS_RE)
        agent_version = bounded_str(agent_version, "agent_version", 32, pattern=VERSION_RE)
        token_hash = sha256_hex(token)
        row = await self.db.table("enrolment_tokens").where("token_hash", token_hash).first()
        now = self.clock.now()
        if (
            row is None
            or not constant_time_equal(row["token_hash"], token_hash)
            or row["consumed_at"] is not None
            or row["expires_at"] <= now
        ):
            raise unauthenticated()

        device_id = new_id()
        credential = new_token(CREDENTIAL_PREFIX)
        try:
            async with self.db.atomic():
                await self.db.insert("enrolment_consumptions", {"token_id": row["id"], "device_id": device_id, "consumed_at": now})
                await self.db.insert(
                    "devices",
                    {
                        "id": device_id,
                        "label": row["label"],
                        "platform": platform,
                        "os_version": os_version,
                        "agent_version": agent_version,
                        "status": "active",
                        "last_seen_at": now,
                        "created_at": now,
                    },
                )
                await self._insert_credential(device_id, credential, self.clock.now_dt() + CREDENTIAL_TTL)
                await self.db.table("enrolment_tokens").where("id", row["id"]).update(
                    {"consumed_at": now, "device_id": device_id}
                )
                await audit.record(
                    self.db, actor_type="device", actor_id=device_id, action="device.enrol", target_id=device_id,
                    outcome="success", request_id=request_id, created_at=now,
                )
        except ConstraintViolation:
            # Concurrent replay of the same token lost the race: nothing was written.
            raise unauthenticated() from None
        return {"device_id": device_id, "credential": credential, "credential_expires_at": fmt(self.clock.now_dt() + CREDENTIAL_TTL)}

    async def _insert_credential(self, device_id: str, credential: str, expires) -> None:
        await self.db.insert(
            "device_credentials",
            {
                "id": new_id(),
                "device_id": device_id,
                "token_hash": sha256_hex(credential),
                "expires_at": fmt(expires),
                "revoked_at": None,
                "created_at": self.clock.now(),
            },
        )

    async def authenticate_device(self, credential: Any) -> dict[str, Any]:
        """Resolves the device from a bearer credential. Malformed input is rejected
        before any database work (REQ-CLD-013)."""
        if not token_well_formed(credential, CREDENTIAL_PREFIX):
            raise unauthenticated()
        token_hash = sha256_hex(credential)
        cred = await self.db.table("device_credentials").where("token_hash", token_hash).first()
        now = self.clock.now()
        if (
            cred is None
            or not constant_time_equal(cred["token_hash"], token_hash)
            or cred["revoked_at"] is not None
            or cred["expires_at"] <= now
        ):
            raise unauthenticated()
        device = await self.db.table("devices").where("id", cred["device_id"]).first()
        if device is None or device["status"] != "active":
            raise unauthenticated()
        device["_credential_id"] = cred["id"]
        return device

    async def rotate_credential(self, device_id: str, current: str, *, request_id: str) -> dict[str, Any]:
        device = await self.authenticate_device(current)
        if device["id"] != device_id:
            raise unauthenticated()
        new = new_token(CREDENTIAL_PREFIX)
        now = self.clock.now_dt()
        old_cred = await self.db.table("device_credentials").where("id", device["_credential_id"]).first()
        overlap_until = min(old_cred["expires_at"], fmt(now + ROTATION_OVERLAP))
        async with self.db.atomic():
            await self._insert_credential(device_id, new, now + CREDENTIAL_TTL)
            await self.db.table("device_credentials").where("id", device["_credential_id"]).update({"expires_at": overlap_until})
            await audit.record(
                self.db, actor_type="device", actor_id=device_id, action="device.credential_rotate", target_id=device_id,
                outcome="success", request_id=request_id, created_at=fmt(now),
            )
        return {"credential": new, "credential_expires_at": fmt(now + CREDENTIAL_TTL), "previous_valid_until": overlap_until}

    async def revoke_device(self, device_id: str, *, actor_id: str, request_id: str, actor_type: str = "human",
                            action: str = "device.revoke") -> None:
        device = await self.db.table("devices").where("id", device_id).first()
        if device is None:
            raise not_found()
        now = self.clock.now()
        async with self.db.atomic():
            await self.db.table("devices").where("id", device_id).update({"status": "revoked"})
            await self.db.table("device_credentials").where("device_id", device_id).where("revoked_at", None).update(
                {"revoked_at": now}
            )
            await audit.record(
                self.db, actor_type=actor_type, actor_id=actor_id, action=action, target_id=device_id,
                outcome="success", request_id=request_id, created_at=now,
            )


__all__ = ["DeviceService", "ApiError"]
