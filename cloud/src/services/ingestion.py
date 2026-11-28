"""Device heartbeat and idempotent alert-batch ingestion.

REQ-CLD-010/013/014/018/019, DET-EXEC-003, REQ-CLD-024..026.

Per item, the receipt, alert insert-or-ignore, monotonic revision update and
closed-day dirty flag go in ONE atomic D1 batch. The receipt's UNIQUE
(device_id, message_id) constraint is the idempotency guard. An item is
acknowledged only after its batch commits. Each item gets its own batch, so
item results are unambiguous and one bad item never blocks the others.
"""

from __future__ import annotations

import json
import re
from datetime import timedelta
from typing import Any

from common import (
    ApiError,
    Clock,
    bounded_int,
    bounded_str,
    fmt,
    is_uuid,
    parse_time,
    schema_error,
    sha256_hex,
)
from db import ConstraintViolation, Database
from repositories import audit

SEVERITIES = {"informational", "low", "medium", "high", "critical"}
CONFIDENCES = {"low", "medium", "high"}
RULE_ID_RE = re.compile(r"[A-Z][A-Z0-9]{1,15}-[0-9]{3}\Z")
IOC_RE = re.compile(r"(sha256:[0-9a-f]{64}|cdhash:[0-9a-f]{40}|domain:[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
KEY_RE = re.compile(r"[a-z0-9_.]{1,64}\Z")
MAX_EVIDENCE_BYTES = 8 * 1024
MAX_SUMMARY = 512
ABSOLUTE_MAX_BATCH = 25
ALERT_REQUIRED = {
    "alert_id",
    "rule_id",
    "rule_version",
    "severity",
    "confidence",
    "first_seen_at",
    "last_seen_at",
    "count",
    "summary",
    "evidence",
    "source_revision",
}
ALERT_OPTIONAL = {"ioc", "target_sha256"}
FDA_MAX_VALIDITY = 300
LIVENESS_LIMIT = timedelta(minutes=32)  # 2 × 15 min heartbeat + 2 min jitter (REQ-CLD-024)
PROTECTION = {"protected", "degraded", "unprotected", "unknown"}
FDA_STATES = {"granted", "denied", "unknown", "not_applicable"}


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def canonical_digest(obj: Any) -> str:
    return sha256_hex(canonical_json(obj))


def _depth_ok(obj: Any, depth: int = 0) -> bool:
    if depth > 8:
        return False
    if isinstance(obj, dict):
        return all(isinstance(k, str) and _depth_ok(v, depth + 1) for k, v in obj.items())
    if isinstance(obj, list):
        return all(_depth_ok(v, depth + 1) for v in obj)
    return obj is None or isinstance(obj, (str, int, bool)) and not isinstance(obj, float)


def validate_alert(a: Any) -> dict[str, Any]:
    if not isinstance(a, dict):
        raise schema_error("alert must be an object")
    keys = set(a)
    if not ALERT_REQUIRED <= keys or keys - ALERT_REQUIRED - ALERT_OPTIONAL:
        raise schema_error("alert has missing or unexpected fields")
    if not is_uuid(a["alert_id"]):
        raise schema_error("alert_id must be a UUID")
    bounded_str(a["rule_id"], "rule_id", 32, pattern=RULE_ID_RE)
    bounded_int(a["rule_version"], "rule_version", 1, 2**31 - 1)
    if a["severity"] not in SEVERITIES or a["confidence"] not in CONFIDENCES:
        raise schema_error("invalid severity or confidence")
    first, last = parse_time(a["first_seen_at"]), parse_time(a["last_seen_at"])
    if first is None or last is None or last < first:
        raise schema_error("first_seen_at/last_seen_at invalid")
    bounded_int(a["count"], "count", 1, 1_000_000_000)
    bounded_int(a["source_revision"], "source_revision", 1, 2**53)
    bounded_str(a["summary"], "summary", MAX_SUMMARY)
    if not isinstance(a["evidence"], dict) or not _depth_ok(a["evidence"]):
        raise schema_error("evidence must be a bounded JSON object")
    evidence = canonical_json(a["evidence"])
    if len(evidence.encode("utf-8")) > MAX_EVIDENCE_BYTES:
        raise schema_error("evidence exceeds 8 KiB")
    if "ioc" in a and a["ioc"] is not None:
        bounded_str(a["ioc"], "ioc", 260, pattern=IOC_RE)
    if "target_sha256" in a and (not isinstance(a["target_sha256"], str) or not HEX64.match(a["target_sha256"])):
        raise schema_error("target_sha256 must be 64 lowercase hex characters")
    return {"evidence_json": evidence, "first": first, "last": last}


def derive_status(device: dict[str, Any], *, now: str) -> dict[str, Any]:
    """Current protection as the dashboard may show it. Uses server receipt
    times only. Expired FDA evidence or a stale heartbeat means unknown, never
    protected (REQ-CLD-024/025)."""
    now_dt = parse_time(now)
    seen = parse_time(device.get("last_seen_at"))
    reported = device.get("protection_status") or "unknown"
    out: dict[str, Any] = {"last_reported_protection": reported, "receipt_age_seconds": None}
    if device.get("status") != "active":
        return {**out, "liveness": "revoked", "current_protection": "unknown", "reason": "device_revoked"}
    if seen is None or now_dt is None:
        return {**out, "liveness": "never", "current_protection": "unknown", "reason": "no_heartbeat"}
    out["receipt_age_seconds"] = max(0, int((now_dt - seen).total_seconds()))
    if now_dt - seen > LIVENESS_LIMIT:
        return {**out, "liveness": "stale", "current_protection": "unknown", "reason": "heartbeat_stale"}
    out["liveness"] = "live"
    if device.get("platform") == "macos" and reported != "unprotected":
        # Fresh FDA evidence is required to claim protected or degraded coverage.
        # A live report of "unprotected" needs no permission evidence to be believed.
        valid_until = parse_time(device.get("fda_valid_until"))
        if valid_until is None or now_dt > valid_until:
            return {**out, "current_protection": "unknown", "reason": "permission_verification_expired"}
    current = reported if reported in PROTECTION else "unknown"
    reason = device.get("protection_reason")
    if device.get("platform") == "ios" and device.get("integrity_state") in ("failed", "unverified"):
        # An iPhone report that the attested app key didn't sign can't be trusted to say "safe".
        code = "app_integrity_failed" if device["integrity_state"] == "failed" else "app_integrity_unverified"
        reason = ",".join(r for r in (code, reason) if r)
        if current == "protected":
            current = "degraded"
    return {**out, "current_protection": current, "reason": reason}


class IngestionService:
    def __init__(self, db: Database, clock: Clock, *, max_batch: int = 8, on_new_alert=None) -> None:
        # Called once per newly created alert (never for later revisions); used for automatic response.
        self.on_new_alert = on_new_alert
        if not 1 <= max_batch <= ABSOLUTE_MAX_BATCH:
            raise ValueError("max_batch must be 1..25")
        self.db = db
        self.clock = clock
        self.max_batch = max_batch

    # ------------------------------------------------------------ alerts

    async def ingest_alerts(self, device: dict[str, Any], body: Any, *, request_id: str) -> dict[str, Any]:
        if not isinstance(body, dict) or set(body) != {"schema_version", "items"}:
            raise schema_error("body must contain schema_version and items")
        if body["schema_version"] != 1 or type(body["schema_version"]) is not int:
            raise schema_error("unsupported schema_version")
        items = body["items"]
        if not isinstance(items, list):
            raise schema_error("items must be a list")
        if len(items) > self.max_batch:
            raise ApiError(413, "batch_too_large", f"at most {self.max_batch} items per batch")
        ids = [i.get("message_id") for i in items if isinstance(i, dict)]
        if len(ids) != len(set(ids)):
            raise schema_error("duplicate message_id in batch")
        results = []
        for it in items:
            results.append(await self._ingest_one(device, it, request_id))
        return {"items": results}

    async def _ingest_one(self, device: dict[str, Any], it: Any, request_id: str) -> dict[str, Any]:
        mid = it.get("message_id") if isinstance(it, dict) else None

        def rejected(code: str, retryable: bool = False) -> dict[str, Any]:
            return {"message_id": mid if is_uuid(mid) else None, "status": "rejected", "code": code, "retryable": retryable}

        if not isinstance(it, dict) or set(it) != {"message_id", "payload_digest", "alert"} or not is_uuid(mid):
            return rejected("schema_error")
        try:
            checked = validate_alert(it["alert"])
        except ApiError:
            return rejected("schema_error")
        digest = canonical_digest(it["alert"])
        if not isinstance(it["payload_digest"], str) or not HEX64.match(it["payload_digest"]) or it["payload_digest"] != digest:
            return rejected("digest_mismatch")

        existing = await self._receipt(device["id"], mid)
        if existing is not None:
            return await self._classify_existing(device, mid, existing, digest, request_id)

        a = it["alert"]
        prior = await self.db.table("alerts").where("id", a["alert_id"]).first()
        if prior is not None and prior["device_id"] != device["id"]:
            await audit.record(
                self.db, actor_type="device", actor_id=device["id"], action="ingest.foreign_alert_id", target_id=a["alert_id"],
                outcome="denied", request_id=request_id, created_at=self.clock.now(),
            )
            return rejected("forbidden")

        now = self.clock.now()
        day = now[:10]
        try:
            async with self.db.atomic():
                await self.db.insert(
                    "ingest_receipts",
                    {"device_id": device["id"], "message_id": mid, "payload_digest": digest, "alert_id": a["alert_id"], "received_at": now},
                )
                await self.db.table("alerts").insert_or_ignore(
                    {
                        "id": a["alert_id"],
                        "device_id": device["id"],
                        "platform": device["platform"],  # from the credential, never the body
                        "group_id": device.get("group_id"),
                        "rule_id": a["rule_id"],
                        "rule_version": a["rule_version"],
                        "reported_severity": a["severity"],
                        "confidence": a["confidence"],
                        "first_seen_at": a["first_seen_at"],
                        "last_seen_at": a["last_seen_at"],
                        "count": a["count"],
                        "status": "open",
                        "status_reason": None,
                        "version": 1,
                        "summary": a["summary"],
                        "evidence_json": checked["evidence_json"],
                        "ioc": a.get("ioc"),
                        "target_sha256": a.get("target_sha256"),
                        "source_revision": a["source_revision"],
                        "cloud_created_at": now,
                        "cloud_created_day": day,
                        "updated_at": now,
                    }
                )
                # Monotonic cumulative revision; disposition and immutable fields untouched.
                await (
                    self.db.table("alerts")
                    .where("id", a["alert_id"])
                    .where("device_id", device["id"])
                    .where("source_revision", "<", a["source_revision"])
                    .update(
                        {
                            "count": a["count"],
                            "last_seen_at": a["last_seen_at"],
                            "summary": a["summary"],
                            "evidence_json": checked["evidence_json"],
                            "source_revision": a["source_revision"],
                            "updated_at": now,
                        }
                    )
                )
                await (
                    self.db.table("overview_day_state")
                    .where("day", day)
                    .where_not_null("completed_at")
                    .increment("generation", 1, {"dirty": True})
                )
        except ConstraintViolation:
            existing = await self._receipt(device["id"], mid)
            if existing is None:
                return rejected("persistence_failed", retryable=True)
            return await self._classify_existing(device, mid, existing, digest, request_id)
        if prior is None and self.on_new_alert is not None:
            await self.on_new_alert(device, a, request_id)
        return {"message_id": mid, "status": "accepted", "alert_id": a["alert_id"]}

    async def _receipt(self, device_id: str, mid: str) -> dict[str, Any] | None:
        return await self.db.table("ingest_receipts").where("device_id", device_id).where("message_id", mid).first()

    async def _classify_existing(self, device, mid, existing, digest, request_id) -> dict[str, Any]:
        if existing["payload_digest"] == digest:
            return {"message_id": mid, "status": "duplicate", "alert_id": existing["alert_id"]}
        await audit.record(
            self.db, actor_type="device", actor_id=device["id"], action="ingest.digest_conflict", target_id=mid,
            outcome="denied", request_id=request_id, created_at=self.clock.now(),
        )
        return {"message_id": mid, "status": "rejected", "code": "conflict", "retryable": False}

    # ------------------------------------------------------------ heartbeat

    async def heartbeat(self, device: dict[str, Any], body: Any, *, request_id: str) -> dict[str, Any]:
        allowed = {
            "schema_version", "platform", "agent_version", "os_version", "protection_status", "reason_codes", "permission",
            "sensor_session", "connectivity", "counters", "coverage", "posture", "last_observation_at", "policy_version",
        }
        if not isinstance(body, dict) or set(body) - allowed or body.get("schema_version") != 1:
            raise schema_error("invalid heartbeat")
        if body.get("platform") != device["platform"]:
            raise schema_error("platform does not match enrolled device")
        if body.get("protection_status") not in PROTECTION:
            raise schema_error("invalid protection_status")
        reasons = body.get("reason_codes", [])
        if not isinstance(reasons, list) or len(reasons) > 16 or not all(isinstance(r, str) and KEY_RE.match(r) for r in reasons):
            raise schema_error("invalid reason_codes")
        agent = bounded_str(body.get("agent_version"), "agent_version", 32)
        osv = bounded_str(body.get("os_version"), "os_version", 64)
        session = bounded_str(body.get("sensor_session"), "sensor_session", 64, required=False)
        conn = body.get("connectivity", "online")
        if conn not in {"online", "degraded"}:
            raise schema_error("invalid connectivity")
        policy_version = bounded_str(body.get("policy_version"), "policy_version", 64, required=False)
        counters = self._bounded_map(body.get("counters", {}), "counters", int_values=True)
        coverage = self._bounded_map(body.get("coverage", {}), "coverage", int_values=False)
        posture = body.get("posture")
        if posture is not None:
            posture = self._bounded_map(posture, "posture", int_values=None)
        if body.get("last_observation_at") is not None and parse_time(body["last_observation_at"]) is None:
            raise schema_error("invalid last_observation_at")

        now_dt = self.clock.now_dt()
        fda_state, fda_reported, fda_valid_until = "not_applicable", None, None
        perm = body.get("permission")
        if device["platform"] == "macos":
            if not isinstance(perm, dict) or set(perm) - {"fda_state", "verified_at", "remaining_validity_seconds"}:
                raise schema_error("macOS heartbeat requires permission verification state")
            fda_state = perm.get("fda_state")
            if fda_state not in FDA_STATES - {"not_applicable"}:
                raise schema_error("invalid fda_state")
            if perm.get("verified_at") is not None and parse_time(perm["verified_at"]) is None:
                raise schema_error("invalid verified_at")
            fda_reported = perm.get("verified_at")
            remaining = perm.get("remaining_validity_seconds", 0)
            if type(remaining) is not int or remaining < 0:
                raise schema_error("invalid remaining_validity_seconds")
            if fda_state == "granted" and remaining > 0:
                # Device clocks are untrusted: freshness derives from server receipt, capped at 300 s.
                fda_valid_until = fmt(now_dt + timedelta(seconds=min(remaining, FDA_MAX_VALIDITY)))
        now = fmt(now_dt)
        await self.db.table("devices").where("id", device["id"]).update(
            {
                "last_seen_at": now,
                "agent_version": agent,
                "os_version": osv,
                "protection_status": body["protection_status"],
                "protection_reason": ",".join(reasons)[:64] or None,
                "fda_state": fda_state,
                "fda_reported_verified_at": fda_reported,
                "fda_valid_until": fda_valid_until,
                "connectivity": conn,
                "sensor_session": session,
                "coverage_json": canonical_json({"coverage": coverage, "counters": counters}),
                "posture_json": canonical_json(posture) if posture is not None else None,
                "policy_version": policy_version,
            }
        )
        return {"received_at": now, "fda_valid_until": fda_valid_until}

    @staticmethod
    def _bounded_map(value: Any, name: str, *, int_values: bool | None) -> dict[str, Any]:
        if not isinstance(value, dict) or len(value) > 64:
            raise schema_error(f"{name} must be an object with at most 64 entries")
        for k, v in value.items():
            if not isinstance(k, str) or not KEY_RE.match(k):
                raise schema_error(f"invalid {name} key")
            if int_values is True:
                if type(v) is not int or not 0 <= v <= 2**53:
                    raise schema_error(f"{name} values must be non-negative integers")
            elif int_values is False:
                if not isinstance(v, str) or len(v) > 32:
                    raise schema_error(f"{name} values must be short strings")
            elif not (v is None or isinstance(v, bool) or (isinstance(v, str) and len(v) <= 64) or (type(v) is int and abs(v) <= 2**53)):
                raise schema_error(f"invalid {name} value")
        return value
