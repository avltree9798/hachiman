"""On-demand scans for iPhones via APNs background ("silent") pushes.

A push only wakes the app; it carries no parameters the app acts on beyond "run
your normal scan, report and list sync now". It is therefore not signed: anyone
able to send one could at most make the phone do its routine work early. iOS
decides whether and when to deliver it (background pushes are throttled), so
the console shows whether the device actually reported afterwards.

Auth is APNs token-based: an ES256 JWT from the team's .p8 key (Worker secret
APNS_AUTH_KEY), cached per isolate and renewed well inside Apple's one-hour limit.
"""

from __future__ import annotations

import base64
import json
import re
import time
from datetime import timedelta
from typing import Any, Awaitable, Callable

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from common import ApiError, Clock, fmt, is_uuid, not_found, schema_error
from db import Database
from repositories import audit

HOSTS = {"development": "api.sandbox.push.apple.com", "production": "api.push.apple.com"}
TOKEN_RE = re.compile(r"[0-9a-f]{64,200}\Z")
MIN_INTERVAL = timedelta(seconds=60)
FLEET_CAP = 40  # subrequests per invocation stay well under the Workers Free limit (50)
JWT_TTL_SECONDS = 50 * 60
DEAD_TOKEN_REASONS = {"BadDeviceToken", "Unregistered", "DeviceTokenNotForTopic"}

Send = Callable[[str, dict[str, str], bytes], Awaitable[tuple[int, str]]]
_JWT_CACHE: dict[str, tuple[float, str]] = {}  # key_id -> (issued_at, jwt); public-key material only


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class ApnsSigner:
    def __init__(self, *, key_pem: str, key_id: str, team_id: str) -> None:
        if not re.fullmatch(r"[A-Z0-9]{10}", key_id or "") or not re.fullmatch(r"[A-Z0-9]{10}", team_id or ""):
            raise ValueError("APNs key ID and team ID are 10 uppercase letters/digits")
        key = serialization.load_pem_private_key(key_pem.encode(), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
            raise ValueError("APNs auth key must be a P-256 .p8 key")
        self._key, self.key_id, self.team_id = key, key_id, team_id

    def token(self, now: float | None = None) -> str:
        now = time.time() if now is None else now
        cached = _JWT_CACHE.get(self.key_id)
        if cached and now - cached[0] < JWT_TTL_SECONDS:
            return cached[1]
        head = _b64url(json.dumps({"alg": "ES256", "kid": self.key_id}, separators=(",", ":")).encode())
        body = _b64url(json.dumps({"iss": self.team_id, "iat": int(now)}, separators=(",", ":")).encode())
        r, s = decode_dss_signature(self._key.sign(f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256())))
        jwt = f"{head}.{body}.{_b64url(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"
        _JWT_CACHE[self.key_id] = (now, jwt)
        return jwt


class PushService:
    def __init__(self, db: Database, clock: Clock, *, signer: ApnsSigner | None, topic: str | None, send: Send | None) -> None:
        self.db, self.clock, self.signer, self.topic, self.send = db, clock, signer, topic, send

    # ---- device

    async def register(self, device: dict[str, Any], body: Any) -> dict[str, Any]:
        if device["platform"] != "ios":
            raise ApiError(409, "unsupported_device", "push tokens are for iPhones")
        if not isinstance(body, dict) or set(body) != {"token", "environment"}:
            raise schema_error("body must contain token and environment")
        token, env = body["token"], body["environment"]
        if not isinstance(token, str) or not TOKEN_RE.match(token):
            raise schema_error("token must be the APNs device token in lowercase hex")
        if env not in HOSTS:
            raise schema_error("environment must be development or production")
        await self.db.table("devices").where("id", device["id"]).update(
            {"push_token": token, "push_env": env, "push_token_updated_at": self.clock.now()})
        return {"registered": True}

    # ---- admin

    def _configured(self) -> None:
        if self.signer is None or not self.topic or self.send is None:
            raise ApiError(503, "push_not_configured", "APNs isn't configured (APNS_AUTH_KEY, APNS_KEY_ID, APNS_TEAM_ID, APNS_TOPIC)")

    async def _push(self, d: dict[str, Any], request_id: str) -> dict[str, Any]:
        assert self.signer and self.topic and self.send
        payload = json.dumps({"aps": {"content-available": 1}, "hachiman": {"action": "scan", "request_id": request_id}},
                             separators=(",", ":")).encode()
        headers = {
            "authorization": f"bearer {self.signer.token()}", "apns-topic": self.topic, "apns-push-type": "background",
            "apns-priority": "5",  # Apple requires 5 for background pushes
            "apns-expiration": str(int(time.time()) + 3600), "content-type": "application/json",
        }
        url = f"https://{HOSTS[d['push_env']]}/3/device/{d['push_token']}"
        try:
            status, text = await self.send(url, headers, payload)
        except Exception as exc:
            status, text = 0, json.dumps({"reason": f"transport:{type(exc).__name__}"})
        reason = None
        if status != 200:
            try:
                reason = str(json.loads(text).get("reason", "unknown"))[:48]
            except (ValueError, AttributeError):
                reason = "unknown"
        result = "sent" if status == 200 else f"failed:{reason}"
        update: dict[str, Any] = {"push_last_sent_at": self.clock.now(), "push_last_result": result[:64]}
        if reason in DEAD_TOKEN_REASONS or status == 410:
            update["push_token"] = None  # the app registers a fresh token next time it runs
        await self.db.table("devices").where("id", d["id"]).update(update)
        return {"device_id": d["id"], "result": result, "apns_status": status}

    async def scan_device(self, device_id: str, *, actor_id: str, request_id: str) -> dict[str, Any]:
        self._configured()
        if not is_uuid(device_id):
            raise not_found()
        d = await self.db.table("devices").select("id", "platform", "status", "push_token", "push_env", "push_last_sent_at") \
            .where("id", device_id).first()
        if d is None:
            raise not_found()
        if d["platform"] != "ios" or d["status"] != "active":
            raise ApiError(409, "unsupported_device", "on-demand scans by push are for active iPhones")
        if not d["push_token"]:
            raise ApiError(409, "no_push_token", "this iPhone hasn't registered for pushes yet; open the app once")
        if d["push_last_sent_at"] and d["push_last_sent_at"] > fmt(self.clock.now_dt() - MIN_INTERVAL):
            raise ApiError(429, "too_soon", "a scan was requested less than a minute ago")
        out = await self._push(d, request_id)
        await audit.record(self.db, actor_type="human", actor_id=actor_id, action="device.scan_request", target_id=device_id,
                           outcome="success" if out["result"] == "sent" else "failure", request_id=request_id,
                           created_at=self.clock.now())
        return out

    async def scan_fleet(self, body: Any, *, actor_id: str, request_id: str) -> dict[str, Any]:
        self._configured()
        if not isinstance(body, dict) or set(body) - {"group_id"}:
            raise schema_error("body may contain group_id")
        q = self.db.table("devices").select("id", "push_token", "push_env", "push_last_sent_at").where("platform", "ios") \
            .where("status", "active").where_not_null("push_token")
        if body.get("group_id") is not None:
            if not is_uuid(body["group_id"]):
                raise schema_error("group_id must be a UUID")
            q = q.where("group_id", body["group_id"])
        rows = list(await q.order_by("id").limit(FLEET_CAP + 1).get())
        cutoff = fmt(self.clock.now_dt() - MIN_INTERVAL)
        targets = [d for d in rows[:FLEET_CAP] if not (d["push_last_sent_at"] and d["push_last_sent_at"] > cutoff)]
        results = [await self._push(d, request_id) for d in targets]
        if results:
            await audit.record(self.db, actor_type="human", actor_id=actor_id, action="fleet.scan_request", target_id=body.get("group_id"),
                               outcome="success", request_id=request_id, created_at=self.clock.now())
        return {"sent": sum(r["result"] == "sent" for r in results), "failed": sum(r["result"] != "sent" for r in results),
                "skipped_recent": len(rows[:FLEET_CAP]) - len(targets), "over_limit": len(rows) > FLEET_CAP}
