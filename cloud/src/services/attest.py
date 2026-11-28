"""App Attest for iOS devices: one-time challenges, key attestation, and the
assertion every report must carry. The result is the device's integrity state."""

from __future__ import annotations

import base64
import binascii
import hashlib
import secrets
from datetime import timedelta
from typing import Any

from auth.app_attest import AttestError, verify_assertion, verify_attestation
from common import ApiError, Clock, fmt, schema_error
from db import Database
from repositories import audit

CHALLENGE_TTL = timedelta(minutes=5)


def _b64(value: Any, name: str, limit: int) -> bytes:
    if not isinstance(value, str) or len(value) > limit * 2:
        raise schema_error(f"{name} must be base64")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise schema_error(f"{name} must be base64") from None
    if not raw or len(raw) > limit:
        raise schema_error(f"{name} has an invalid length")
    return raw


class AttestService:
    def __init__(self, db: Database, clock: Clock, *, app_id: str | None, root_pem: str, allow_development: bool) -> None:
        self.db = db
        self.clock = clock
        self.app_id = app_id
        self.root_pem = root_pem
        self.allow_development = allow_development

    @property
    def enabled(self) -> bool:
        return bool(self.app_id)

    def _require(self, device: dict[str, Any]) -> None:
        if not self.enabled:
            raise ApiError(503, "app_attest_not_configured", "App Attest is not configured on this deployment")
        if device["platform"] != "ios":
            raise ApiError(422, "unsupported_platform", "App Attest applies to iOS devices")

    async def issue_challenge(self, device: dict[str, Any]) -> dict[str, Any]:
        self._require(device)
        challenge = secrets.token_bytes(32)
        expires = fmt(self.clock.now_dt() + CHALLENGE_TTL)
        # Only the hash is stored; issuing a new one replaces any outstanding challenge.
        await self.db.table("attest_challenges").upsert(
            [{"device_id": device["id"], "challenge_hash": hashlib.sha256(challenge).hexdigest(), "expires_at": expires}], "device_id")
        return {"challenge": base64.b64encode(challenge).decode(), "expires_at": expires}

    async def _take_challenge(self, device_id: str) -> bytes | None:
        """The outstanding challenge's SHA-256, consumed whether or not it is then used successfully."""
        row = await self.db.table("attest_challenges").select("challenge_hash", "expires_at").where("device_id", device_id).first()
        await self.db.table("attest_challenges").where("device_id", device_id).delete()
        if row is None or row["expires_at"] <= self.clock.now():
            return None
        return bytes.fromhex(row["challenge_hash"])

    async def _set_integrity(self, device_id: str, state: str, reason: str | None) -> None:
        await self.db.table("devices").where("id", device_id).update({"integrity_state": state, "integrity_reason": reason})

    async def attest(self, device: dict[str, Any], body: Any, *, request_id: str) -> dict[str, Any]:
        self._require(device)
        if not isinstance(body, dict) or set(body) != {"key_id", "attestation"}:
            raise schema_error("body must contain key_id and attestation")
        key_id = _b64(body["key_id"], "key_id", 32)
        attestation = _b64(body["attestation"], "attestation", 16 * 1024)
        pending = await self._take_challenge(device["id"])
        if pending is None:
            raise ApiError(422, "challenge_invalid", "request a new challenge first")
        try:
            out = verify_attestation(attestation, challenge_digest=pending, key_id=key_id, app_id=self.app_id or "",
                                     root_pem=self.root_pem, allow_development=self.allow_development, now=self.clock.now_dt())
        except AttestError as e:
            await self._set_integrity(device["id"], "failed", e.code)
            await audit.record(self.db, actor_type="device", actor_id=device["id"], action="device.attest", target_id=device["id"],
                               outcome="failure", request_id=request_id, created_at=self.clock.now(), detail=e.code)
            raise ApiError(422, "attestation_rejected", f"attestation rejected: {e.code}") from None
        now = self.clock.now()
        async with self.db.atomic():
            await self.db.table("attest_keys").upsert([{
                "device_id": device["id"], "key_id": base64.b64encode(key_id).decode(), "public_key": base64.b64encode(out.public_key).decode(),
                "counter": 0, "environment": out.environment, "attested_at": now, "last_assertion_at": None}], "device_id")
            await self.db.table("devices").where("id", device["id"]).update({"integrity_state": "verified", "integrity_reason": None})
            await audit.record(self.db, actor_type="device", actor_id=device["id"], action="device.attest", target_id=device["id"],
                               outcome="success", request_id=request_id, created_at=now, detail=out.environment)
        return {"integrity": "attested", "environment": out.environment}

    async def check_report(self, device: dict[str, Any], raw_body: bytes, assertion_b64: str | None) -> str:
        """Verifies the assertion on an iOS report; returns the new integrity state."""
        if not self.enabled or device["platform"] != "ios":
            return "not_applicable"
        key = await self.db.table("attest_keys").select("public_key", "counter").where("device_id", device["id"]).first()
        pending = await self._take_challenge(device["id"])
        if key is None:
            await self._set_integrity(device["id"], "unverified", "not_attested")
            return "unverified"
        if not assertion_b64:
            await self._set_integrity(device["id"], "failed", "assertion_missing")
            return "failed"
        if pending is None:
            await self._set_integrity(device["id"], "failed", "challenge_invalid")
            return "failed"
        try:
            assertion = base64.b64decode(assertion_b64, validate=True)
            client_data = pending + hashlib.sha256(raw_body).digest()
            counter = verify_assertion(assertion, client_data=client_data, public_key=base64.b64decode(key["public_key"]),
                                       previous_counter=key["counter"], app_id=self.app_id or "")
        except (AttestError, binascii.Error, ValueError) as e:
            await self._set_integrity(device["id"], "failed", getattr(e, "code", "malformed"))
            return "failed"
        async with self.db.atomic():
            # Guarded by the counter we read: a concurrent report with the same counter can't both win.
            await self.db.table("attest_keys").where("device_id", device["id"]).where("counter", key["counter"]).update(
                {"counter": counter, "last_assertion_at": self.clock.now()})
            await self.db.table("devices").where("id", device["id"]).update({"integrity_state": "verified", "integrity_reason": None})
        return "verified"
