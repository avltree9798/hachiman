"""Alert delivery: Slack, Discord and signed generic webhooks (SIEM collectors).

New alerts at or above a channel's minimum severity are queued in an outbox,
sent right away (best effort, bounded) and retried by the cron job with backoff.
Channel URLs are credentials (Slack and Discord embed a token), so the API only
ever shows a masked form. Generic webhooks are signed: X-Hachiman-Signature is
sha256=HMAC(secret, timestamp + "." + body), with the secret shown once.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import time
from datetime import timedelta
from typing import Any, Awaitable, Callable
from urllib.parse import urlsplit

from common import ApiError, Clock, bounded_str, fmt, is_uuid, new_id, not_found, schema_error
from db import Database
from repositories import audit

SEVERITIES = ["informational", "low", "medium", "high", "critical"]
KINDS = {"slack", "discord", "webhook"}
MAX_CHANNELS = 10
SEND_NOW = 6  # per ingest request (Workers subrequest budget)
CRON_BATCH = 20
BACKOFF = [timedelta(minutes=1), timedelta(minutes=5), timedelta(minutes=15), timedelta(hours=1), timedelta(hours=6)]
Post = Callable[[str, dict[str, str], bytes], Awaitable[tuple[int, str]]]


def check_url(kind: str, url: Any) -> str:
    if not isinstance(url, str) or len(url) > 1024:
        raise schema_error("url must be an https URL")
    try:
        u = urlsplit(url)
    except ValueError:
        raise schema_error("url must be an https URL") from None
    host = (u.hostname or "").lower()
    if u.scheme != "https" or not host or u.username or u.password:
        raise schema_error("url must be an https URL without credentials")
    try:
        ipaddress.ip_address(host)
        raise schema_error("use a hostname, not an IP address")
    except ValueError:
        pass
    if host in ("localhost",) or host.endswith((".local", ".internal", ".localhost")) or "." not in host:
        raise schema_error("url must be a public hostname")
    if kind == "slack" and (host != "hooks.slack.com" or not u.path.startswith("/services/")):
        raise schema_error("Slack URLs look like https://hooks.slack.com/services/…")
    if kind == "discord" and (host not in ("discord.com", "discordapp.com") or not u.path.startswith("/api/webhooks/")):
        raise schema_error("Discord URLs look like https://discord.com/api/webhooks/…")
    return url


def mask(url: str) -> str:
    u = urlsplit(url)
    return f"https://{u.hostname}/…{url[-4:]}" if len(url) > 12 else "https://…"


def at_least(severity: str, minimum: str) -> bool:
    try:
        return SEVERITIES.index(severity) >= SEVERITIES.index(minimum)
    except ValueError:
        return False


def sign(secret: str, timestamp: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()


def render(kind: str, alert: dict[str, Any], device: dict[str, Any], console: str, include_evidence: bool) -> bytes:
    link = f"{console}/#/alert/{alert['id']}"
    who = device.get("label") or f"{'iPhone' if device.get('platform') == 'ios' else 'Mac'} {str(device.get('id', ''))[:8]}"
    sev = alert["reported_severity"]
    if kind in ("slack", "discord"):
        text = f"*[{sev.upper()}] {alert['summary']}*\n{alert['rule_id']} on {who}\n{link}" if kind == "slack" else \
            f"**[{sev.upper()}] {alert['summary']}**\n{alert['rule_id']} on {who}\n{link}"
        return json.dumps({"text": text} if kind == "slack" else {"content": text[:1900], "allowed_mentions": {"parse": []}}).encode()
    body: dict[str, Any] = {
        "type": "hachiman.alert", "alert_id": alert["id"], "rule_id": alert["rule_id"], "severity": sev, "confidence": alert["confidence"],
        "summary": alert["summary"], "device": {"id": device.get("id"), "label": device.get("label"), "platform": device.get("platform")},
        "first_seen_at": alert["first_seen_at"], "last_seen_at": alert["last_seen_at"], "count": alert["count"],
        "target_sha256": alert.get("target_sha256"), "url": link,
    }
    if include_evidence:
        try:
            body["evidence"] = json.loads(alert.get("evidence_json") or "{}")
        except ValueError:
            body["evidence"] = None
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


class NotificationService:
    def __init__(self, db: Database, clock: Clock, *, post: Post | None, console_url: str) -> None:
        self.db, self.clock, self.post, self.console = db, clock, post, console_url.rstrip("/")

    # ---- admin

    @staticmethod
    def view(row: dict[str, Any]) -> dict[str, Any]:
        return {"id": row["id"], "name": row["name"], "kind": row["kind"], "url": mask(row["url"]), "min_severity": row["min_severity"],
                "include_evidence": bool(row["include_evidence"]), "enabled": bool(row["enabled"]), "has_auth_header": bool(row["auth_header"]),
                "created_at": row["created_at"], "last_sent_at": row["last_sent_at"], "last_status": row["last_status"]}

    async def list(self) -> dict[str, Any]:
        rows = list(await self.db.table("notification_channels").order_by("created_at").limit(MAX_CHANNELS).get())
        return {"items": [self.view(r) for r in rows]}

    async def create(self, body: Any, *, actor_id: str, request_id: str) -> dict[str, Any]:
        allowed = {"name", "kind", "url", "min_severity", "include_evidence", "auth_header"}
        if not isinstance(body, dict) or set(body) - allowed or not {"name", "kind", "url", "min_severity"} <= set(body):
            raise schema_error("body must contain name, kind, url and min_severity")
        kind = body["kind"]
        if kind not in KINDS:
            raise schema_error("kind must be slack, discord or webhook")
        url = check_url(kind, body["url"])
        if body["min_severity"] not in SEVERITIES:
            raise schema_error("min_severity must be a severity")
        auth = body.get("auth_header")
        if auth is not None:
            if kind != "webhook" or not isinstance(auth, str) or not 1 <= len(auth) <= 512 or any(c in auth for c in "\r\n"):
                raise schema_error("auth_header is a single-line Authorization value, for webhooks only")
        include = body.get("include_evidence", False)
        if not isinstance(include, bool) or (include and kind != "webhook"):
            raise schema_error("include_evidence is for webhooks only")
        if await self.db.table("notification_channels").count() >= MAX_CHANNELS:
            raise ApiError(409, "too_many_channels", f"at most {MAX_CHANNELS} channels")
        secret = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=") if kind == "webhook" else None
        now = self.clock.now()
        row = {"id": new_id(), "name": bounded_str(body["name"], "name", 64), "kind": kind, "url": url, "auth_header": auth,
               "signing_secret": secret, "min_severity": body["min_severity"], "include_evidence": int(include), "enabled": 1,
               "created_by": actor_id, "created_at": now, "last_sent_at": None, "last_status": None}
        async with self.db.atomic():
            await self.db.insert("notification_channels", row)
            await audit.record(self.db, actor_type="human", actor_id=actor_id, action="notification_channel.create", target_id=row["id"],
                               outcome="success", request_id=request_id, created_at=now, detail=f"{kind} {mask(url)}")
        out = self.view(row)
        if secret:
            out["signing_secret"] = secret  # shown once; verify X-Hachiman-Signature with it
        return out

    async def update(self, channel_id: str, body: Any, *, actor_id: str, request_id: str) -> dict[str, Any]:
        row = await self._get(channel_id)
        if not isinstance(body, dict) or not body or set(body) - {"enabled", "min_severity"}:
            raise schema_error("body may contain enabled and min_severity")
        upd: dict[str, Any] = {}
        if "enabled" in body:
            if not isinstance(body["enabled"], bool):
                raise schema_error("enabled must be true or false")
            upd["enabled"] = int(body["enabled"])
        if "min_severity" in body:
            if body["min_severity"] not in SEVERITIES:
                raise schema_error("min_severity must be a severity")
            upd["min_severity"] = body["min_severity"]
        await self.db.table("notification_channels").where("id", channel_id).update(upd)
        await audit.record(self.db, actor_type="human", actor_id=actor_id, action="notification_channel.update", target_id=channel_id,
                           outcome="success", request_id=request_id, created_at=self.clock.now(), detail=json.dumps(body))
        return self.view({**row, **upd})

    async def delete(self, channel_id: str, *, actor_id: str, request_id: str) -> None:
        await self._get(channel_id)
        async with self.db.atomic():
            await self.db.table("notification_outbox").where("channel_id", channel_id).delete()
            await self.db.table("notification_channels").where("id", channel_id).delete()
            await audit.record(self.db, actor_type="human", actor_id=actor_id, action="notification_channel.delete", target_id=channel_id,
                               outcome="success", request_id=request_id, created_at=self.clock.now())

    async def test(self, channel_id: str) -> dict[str, Any]:
        row = await self._get(channel_id)
        now = self.clock.now()
        sample = {"id": "00000000-0000-4000-8000-000000000000", "rule_id": "TEST", "reported_severity": "low", "confidence": "high",
                  "summary": "Test notification from Hachiman", "first_seen_at": now, "last_seen_at": now, "count": 1,
                  "target_sha256": None, "evidence_json": "{}"}
        status = await self._send(row, sample, {"id": None, "label": "test", "platform": "macos"})
        return {"result": status}

    async def _get(self, channel_id: str) -> dict[str, Any]:
        row = await self.db.table("notification_channels").where("id", channel_id).first() if is_uuid(channel_id) else None
        if row is None:
            raise not_found()
        return row

    # ---- delivery

    async def enqueue(self, alert_id: str, severity: str) -> list[str]:
        """Queues a new alert for every enabled channel it qualifies for. Returns outbox IDs."""
        channels = list(await self.db.table("notification_channels").select("id", "min_severity").where("enabled", 1).limit(MAX_CHANNELS).get())
        now = self.clock.now()
        ids = []
        for c in channels:
            if at_least(severity, c["min_severity"]):
                oid = new_id()
                await self.db.insert("notification_outbox", {"id": oid, "channel_id": c["id"], "alert_id": alert_id, "status": "pending",
                                                             "attempts": 0, "next_at": now, "created_at": now, "last_error": None})
                ids.append(oid)
        return ids

    async def _send(self, channel: dict[str, Any], alert: dict[str, Any], device: dict[str, Any]) -> str:
        if self.post is None:
            return "not_configured"
        body = render(channel["kind"], alert, device, self.console, bool(channel["include_evidence"]))
        headers = {"content-type": "application/json", "user-agent": "Hachiman"}
        if channel["kind"] == "webhook":
            ts = str(int(time.time()))
            headers["x-hachiman-timestamp"] = ts
            headers["x-hachiman-signature"] = sign(channel["signing_secret"] or "", ts, body)
            if channel["auth_header"]:
                headers["authorization"] = channel["auth_header"]
        try:
            status, _ = await self.post(channel["url"], headers, body)
        except Exception as exc:
            status = 0
            result = f"error:{type(exc).__name__}"[:64]
        else:
            result = "sent" if 200 <= status < 300 else f"http_{status}"
        await self.db.table("notification_channels").where("id", channel["id"]).update(
            {"last_sent_at": self.clock.now(), "last_status": result})
        return result

    async def deliver(self, *, only: list[str] | None = None, limit: int = CRON_BATCH) -> dict[str, int]:
        q = self.db.table("notification_outbox").where("status", "pending").where("next_at", "<=", self.clock.now())
        if only is not None:
            if not only:
                return {"sent": 0, "retry": 0, "failed": 0}
            q = q.where_in("id", only[:limit])
        due = list(await q.order_by("next_at").limit(limit).get())
        counts = {"sent": 0, "retry": 0, "failed": 0}
        for o in due:
            channel = await self.db.table("notification_channels").where("id", o["channel_id"]).first()
            alert = await self.db.table("alerts").where("id", o["alert_id"]).first()
            if channel is None or alert is None or not channel["enabled"]:
                await self.db.table("notification_outbox").where("id", o["id"]).update({"status": "failed", "last_error": "gone_or_disabled"})
                counts["failed"] += 1
                continue
            if alert["status"] == "false_positive":
                await self.db.table("notification_outbox").where("id", o["id"]).update({"status": "failed", "last_error": "suppressed"})
                continue
            device = await self.db.table("devices").select("id", "label", "platform").where("id", alert["device_id"]).first() or {}
            result = await self._send(channel, alert, device)
            attempts = o["attempts"] + 1
            if result == "sent":
                await self.db.table("notification_outbox").where("id", o["id"]).update({"status": "sent", "attempts": attempts})
                counts["sent"] += 1
            elif attempts >= len(BACKOFF) + 1:
                await self.db.table("notification_outbox").where("id", o["id"]).update({"status": "failed", "attempts": attempts, "last_error": result})
                counts["failed"] += 1
            else:
                await self.db.table("notification_outbox").where("id", o["id"]).update(
                    {"attempts": attempts, "last_error": result, "next_at": fmt(self.clock.now_dt() + BACKOFF[attempts - 1])})
                counts["retry"] += 1
        return counts


__all__ = ["NotificationService", "SEND_NOW", "re"]
