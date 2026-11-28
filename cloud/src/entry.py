"""Cloudflare Python Worker entrypoint: a thin adapter around api.app.App.

All logic lives in runtime-independent modules covered by tests. This file only
translates the Workers Request/Response objects and wires the scheduled jobs.

M0 verification items (docs/operations/m0-checklist.md): the exact request
body/header accessors and the Response status keyword are not shown in the
Python Workers docs, so the helpers below try the documented SDK forms first
and fail closed (400/500) instead of guessing.
"""

from __future__ import annotations

import base64
import binascii
import json
from typing import Any

from workers import Response, WorkerEntrypoint, fetch  # type: ignore[import-not-found]

from api.app import App, Config
from api.http import LARGE_BODY_BYTES, Request
from auth.jwt import JwksCache, JwtVerifier
from common import Clock
from correlation.fleet import FleetCorrelator, load_fleet_rules
from db import Database, run_migrations
from services.agent_updates import AgentUpdateService
from services.commands import CommandService
from services.ci_releases import AUDIENCE as CI_AUDIENCE, GITHUB_ISSUER, GITHUB_JWKS
from services.content_lists import FeedError, ThreatFeed
from services.malware_feed import MalwareFeed
from services.notifications import NotificationService
from services.vulnerabilities import VulnerabilityService
from services.overview import OverviewService
from services.retention import RetentionService
from services.tamper import SilentAgentSweep

_JWKS: JwksCache | None = None  # per-isolate public-key cache only (no request identity)
_GITHUB_JWKS: JwksCache | None = None  # GitHub Actions OIDC keys (release uploads)
_MIGRATED = False  # per-isolate flag: pending Pyloquent migrations applied


async def _apns_send(url: str, headers: dict[str, str], body: bytes) -> tuple[int, str]:
    """Outbound HTTPS POST (APNs, notification webhooks); a slow endpoint is cut off after 10 s."""
    import asyncio

    resp = await asyncio.wait_for(fetch(url, method="POST", headers=headers, body=body.decode()), timeout=10)
    return int(getattr(resp, "status", 0)), await resp.text()


async def _post_form(url: str, headers: dict[str, str], form: dict[str, str]) -> Any:
    """MalwareBazaar's API takes a form POST with the Auth-Key header."""
    from urllib.parse import urlencode

    resp = await fetch(url, method="POST", headers={**headers, "content-type": "application/x-www-form-urlencoded"}, body=urlencode(form))
    status = int(getattr(resp, "status", 0))
    text = await resp.text()
    if status != 200:
        try:
            q = json.loads(text).get("query_status")
        except (ValueError, AttributeError):
            q = None
        raise FeedError(status, q)
    return json.loads(text)


async def _get_json(url: str, headers: dict[str, str]) -> Any:
    """URLhaus' v1 API takes GET with the Auth-Key header (POST answers 405)."""
    resp = await fetch(url, method="GET", headers=headers)
    status = int(getattr(resp, "status", 0))
    text = await resp.text()
    if status != 200:
        try:
            q = json.loads(text).get("query_status")
        except (ValueError, AttributeError):
            q = None
        raise FeedError(status, q)
    return json.loads(text)


async def _fetch_json(url: str) -> Any:
    resp = await fetch(url)
    status = getattr(resp, "status", 200)
    if status != 200:
        raise RuntimeError(f"JWKS fetch failed with HTTP {status}")
    return json.loads(await resp.text())


def _config(env: Any) -> Config:
    def get(name: str, default: str | None = None) -> str | None:
        value = getattr(env, name, None)
        return str(value) if value is not None else default

    keys = json.loads(get("DEPLOYMENT_ROOT_KEYS", "{}") or "{}")
    profile = get("PROFILE", "free")
    if profile not in ("free", "paid"):
        raise RuntimeError("PROFILE must be free or paid")
    return Config(
        deployment_id=get("DEPLOYMENT_ID") or "",
        deployment_root_keys=keys,
        app_origin=get("APP_ORIGIN") or "",
        bootstrap_admin_subject=get("BOOTSTRAP_ADMIN_SUBJECT"),
        bootstrap_admin_email=get("BOOTSTRAP_ADMIN_EMAIL"),
        access_issuer=get("ACCESS_ISSUER"),
        profile=profile,
        admission_per_hour=int(get("ADMISSION_PER_HOUR", "60") or "60"),
        action_key_id=get("ACTION_KEY_ID"),
        app_attest_app_id=get("APP_ATTEST_APP_ID"),
        app_attest_allow_development=(get("APP_ATTEST_ALLOW_DEVELOPMENT", "false") or "").lower() == "true",
        action_signing_seed=_seed(get("ACTION_SIGNING_KEY")),
        abusech_auth_key=(get("ABUSECH_AUTH_KEY") or "").strip() or None,
        apns_auth_key=(get("APNS_AUTH_KEY") or "").strip() or None,
        apns_key_id=(get("APNS_KEY_ID") or "").strip() or None,
        apns_team_id=(get("APNS_TEAM_ID") or "").strip() or None,
        apns_topic=(get("APNS_TOPIC") or "").strip() or None,
        apns_send=_apns_send,
        release_store=R2ReleaseStore(env.RELEASES) if getattr(env, "RELEASES", None) is not None else None,
        ci_verifier=_github_verifier(),
        ci_repository=(get("CI_REPOSITORY") or "").strip() or None,
        http_post=_apns_send,
    )


def _github_verifier() -> JwtVerifier:
    global _GITHUB_JWKS
    if _GITHUB_JWKS is None:
        _GITHUB_JWKS = JwksCache(GITHUB_JWKS, _fetch_json, ttl_seconds=600)
    return JwtVerifier(issuer=GITHUB_ISSUER, audience=CI_AUDIENCE, jwks=_GITHUB_JWKS, extra_header=frozenset({"x5t"}))


def _absent(v: Any) -> bool:
    """R2 returns JS null for a missing object (pyodide may surface it as None or JsNull)."""
    return v is None or type(v).__name__ in ("JsNull", "JsUndefined") or str(v) in ("null", "undefined")


class R2ReleaseStore:
    """Read-only view of the private release bucket. Writes happen only in the release workflow."""

    MAX_MANIFEST = 4096

    def __init__(self, bucket: Any) -> None:
        self.bucket = bucket

    async def manifest(self, key: str) -> Any:
        obj = await self.bucket.get(key)
        if _absent(obj) or int(obj.size) > self.MAX_MANIFEST:
            return None
        return json.loads(await obj.text())

    async def size(self, key: str) -> int | None:
        head = await self.bucket.head(key)
        return None if _absent(head) else int(head.size)

    async def keys(self, prefix: str) -> list[str]:
        from pyodide.ffi import to_js  # type: ignore[import-not-found]
        from js import Object  # type: ignore[import-not-found]

        listed = await self.bucket.list(to_js({"prefix": prefix, "limit": 200}, dict_converter=Object.fromEntries))
        return [str(o.key) for o in listed.objects]


def _seed(value: str | None) -> bytes | None:
    """ACTION_SIGNING_KEY is a Worker secret: base64 of a raw 32-byte Ed25519 seed.
    Anything malformed disables the action channel (fail closed)."""
    if not value:
        return None
    try:
        raw = base64.b64decode(value.strip(), validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw if len(raw) == 32 else None


def _verifier(env: Any) -> JwtVerifier | None:
    global _JWKS
    issuer = getattr(env, "ACCESS_ISSUER", None)
    audience = getattr(env, "ACCESS_AUD", None)
    if not issuer or not audience:
        return None  # human routes then fail closed with 503
    jwks_url = getattr(env, "JWKS_URL", None) or f"{issuer}/cdn-cgi/access/certs"
    if _JWKS is None or _JWKS.url != jwks_url:
        _JWKS = JwksCache(str(jwks_url), _fetch_json, ttl_seconds=600)
    return JwtVerifier(issuer=str(issuer), audience=str(audience), jwks=_JWKS)


async def _ensure_migrated(env: Any) -> None:
    """Applies pending Pyloquent migrations once per isolate so a fresh
    deployment works before the first cron tick. The runner is idempotent and
    tracked; if another isolate wins a race this one retries on its next request."""
    global _MIGRATED
    if _MIGRATED:
        return
    try:
        await run_migrations(env.DB)
        _MIGRATED = True
    except Exception as exc:
        print(f"migrations deferred type={type(exc).__name__}")


def _headers(request: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    raw = request.headers
    items = raw.items() if hasattr(raw, "items") else raw  # dict-like SDK headers or JS Headers iterator
    for k, v in items:
        out[str(k).lower()] = str(v)
    return out


async def _body(request: Any, headers: dict[str, str]) -> bytes:
    declared = headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > LARGE_BODY_BYTES:
        return b"\0" * (LARGE_BODY_BYTES + 1)  # let the app answer 413 without reading the stream
    if hasattr(request, "bytes"):
        data = await request.bytes()
        return bytes(data)
    return (await request.text()).encode("utf-8")


async def _software_inventory(db: Database, clock: Clock, env: Any) -> Any:
    cfg = _config(env)
    if not cfg.action_key_id or not cfg.action_signing_seed:
        return {"skipped": "no_signing_key"}
    commands = CommandService(db, clock, deployment_id=cfg.deployment_id, key_id=cfg.action_key_id, seed=cfg.action_signing_seed)
    return await VulnerabilityService(db, clock).request_inventories(commands)


async def _agent_updates(db: Database, clock: Clock, env: Any) -> Any:
    cfg = _config(env)
    if not cfg.action_key_id or not cfg.action_signing_seed:
        return {"skipped": "no_signing_key"}
    commands = CommandService(db, clock, deployment_id=cfg.deployment_id, key_id=cfg.action_key_id, seed=cfg.action_signing_seed)
    return await AgentUpdateService(db, clock, commands, cfg.release_store).run()


async def _stream_release(env: Any, resp: Any) -> Any:
    """Passes the R2 object's body straight through (no Python-side copy, so no CPU
    cost for large archives). Authorisation already happened in the app."""
    from pyodide.ffi import to_js  # type: ignore[import-not-found]
    from js import Object, Response as JsResponse  # type: ignore[import-not-found]

    obj = await env.RELEASES.get(resp.stream_key)
    if _absent(obj):
        return Response(json.dumps({"error": {"code": "not_found", "message": "release not in bucket"}}), status=404,
                        headers={"content-type": "application/json"})
    init = to_js({"status": 200, "headers": to_js(resp.headers, dict_converter=Object.fromEntries)}, dict_converter=Object.fromEntries)
    return JsResponse.new(obj.body, init)


async def _store_upload(env: Any, request: Any, headers: dict[str, str], resp: Any, streamed: bool) -> Any:
    """Writes an authorised release upload to R2: the manifest bytes the app validated,
    or the archive request body streamed straight through (bounded by Content-Length)."""
    def error(status: int, code: str, message: str) -> Any:
        return Response(json.dumps({"error": {"code": code, "message": message}}), status=status, headers={"content-type": "application/json"})

    up = resp.upload
    if "bytes" in up:
        await env.RELEASES.put(up["key"], up["bytes"].decode("utf-8"))
    else:
        if not streamed:
            return error(400, "bad_request", "archive uploads must be streamed")
        length = headers.get("content-length", "")
        if not length.isdigit() or not 0 < int(length) <= up["max_bytes"]:
            return error(413, "too_large", "Content-Length is required and must be within the release size limit")
        js_request = getattr(request, "js_object", request)
        await env.RELEASES.put(up["key"], js_request.body)
    return Response(resp.body.decode("utf-8"), status=resp.status, headers=resp.headers)


class Default(WorkerEntrypoint):  # type: ignore[misc]
    async def fetch(self, request: Any) -> Any:
        from urllib.parse import urlsplit

        url = urlsplit(str(request.url))
        headers = _headers(request)
        method = str(request.method).upper()
        # A release archive upload is streamed to R2 below, never read into Python.
        streamed_upload = method == "PUT" and url.path.startswith("/api/v1/device/ci/agent-releases/") and url.path.endswith("/archive")
        body = b"" if streamed_upload else await _body(request, headers) if method in ("POST", "PUT", "PATCH") else b""
        await _ensure_migrated(self.env)
        app = App(_config(self.env), binding=self.env.DB, clock=Clock(), verifier=_verifier(self.env))
        resp = await app.handle(Request(method=method, path=url.path, query_string=url.query, headers=headers, body=body))
        if resp.stream_key is not None:
            return await _stream_release(self.env, resp)
        if resp.upload is not None:
            return await _store_upload(self.env, request, headers, resp, streamed_upload)
        return Response(resp.body.decode("utf-8"), status=resp.status, headers=resp.headers)

    async def scheduled(self, controller: Any, env: Any = None, ctx: Any = None) -> None:
        """Bounded maintenance (REQ-CLD-022, REQ-CAP-006/010). Each job is capped
        and resumable. Failures are logged by type only and retried next tick.

        On a WorkerEntrypoint the bindings live on ``self.env``. The ``env``
        argument is None in the Python runtime (verified locally on workerd)."""
        global _MIGRATED
        env = self.env
        clock = Clock()
        await run_migrations(env.DB)
        _MIGRATED = True
        jobs = [
            ("rollup", lambda db: OverviewService(db, clock).rollup_closed_days(max_days=3)),
            ("correlation", lambda db: FleetCorrelator(db, clock, load_fleet_rules()).run(max_alerts=200)),
            ("retention", lambda db: RetentionService(db, clock).run(batch=90)),
            ("silent_agents", lambda db: SilentAgentSweep(db, clock).run()),
            ("agent_updates", lambda db: _agent_updates(db, clock, env)),
            ("notifications", lambda db: NotificationService(db, clock, post=_apns_send, console_url=_config(env).app_origin).deliver()),
            ("software_inventory", lambda db: _software_inventory(db, clock, env)),
            ("vulnerabilities", lambda db: VulnerabilityService(db, clock, get=_get_json).refresh()),
            ("malware_feed", lambda db: MalwareFeed(db, clock, auth_key=_config(env).abusech_auth_key, post_form=_post_form).run()),
            ("threat_feed", lambda db: ThreatFeed(db, clock, auth_key=_config(env).abusech_auth_key, fetch_json=_get_json).run()),
        ]
        for name, job in jobs:
            try:
                result = await job(Database.from_binding(env.DB))
                print(f"job={name} result={json.dumps(result, default=str)[:200]}")
            except Exception as exc:
                print(f"job={name} failed type={type(exc).__name__}")
