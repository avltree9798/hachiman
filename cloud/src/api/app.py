"""Lightweight native router for the Python Worker (REQ-CLD-001/011/013/014).

Every route declares its actor: public, enrolment, device or a set of human
roles. Human identity comes only from a verified Access/OIDC JWT. Device
identity comes only from the bearer credential, never the request body.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Awaitable, Callable

from api.http import LARGE_BODY_BYTES, MAX_BODY_BYTES, Request, Response, error_response, json_response, parse_json_body, parse_query
from auth.jwt import JwtError, JwtVerifier
from common import ApiError, Clock, fmt, forbidden, new_id, unauthenticated
from db import Database
from services.admin import AdminService
from services.alerts import AlertService
from services.attest import AttestService
from services.commands import CommandService
from services.content_lists import ContentListService
from services.push import ApnsSigner, PushService
from services.agent_updates import AgentUpdateService
from services.ci_releases import CiReleaseService
from services.exceptions import ExceptionService
from services.malware_feed import MalwareFeed, malware_page
from services.vulnerabilities import VulnerabilityService
from services.notifications import SEND_NOW, NotificationService
from services.devices import DeviceService
from services.group_policies import GroupPolicyService
from services.groups import GroupService
from services.hunts import HuntService
from services.shell import ShellService
from services.incidents import IncidentService
from services.ingestion import IngestionService
from services.overview import OverviewService
from services.policies import PolicyService

ALL_ROLES = frozenset({"admin", "analyst", "viewer"})
WRITERS = frozenset({"admin", "analyst"})
ADMIN = frozenset({"admin"})
UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}
UUID = r"(?P<id>[0-9a-f-]{36})"


@dataclass
class Config:
    deployment_id: str
    deployment_root_keys: dict[str, str]
    app_origin: str
    bootstrap_admin_subject: str | None = None
    bootstrap_admin_email: str | None = None
    access_issuer: str | None = None
    profile: str = "free"  # free | paid (REQ-CAP-001), operator-selected
    admission_per_hour: int = 60
    action_key_id: str | None = None
    action_signing_seed: bytes | None = None  # Worker secret; never stored in D1
    app_attest_app_id: str | None = None  # TeamID.BundleID of the iOS app; unset disables App Attest
    app_attest_allow_development: bool = False  # accept development-signed builds (appattestdevelop)
    app_attest_root_pem: str | None = None  # tests only; production uses Apple's pinned root
    abusech_auth_key: str | None = None  # Worker secret; enables the malicious-host feed
    apns_auth_key: str | None = None  # Worker secret: the team's APNs .p8 key (PEM)
    apns_key_id: str | None = None
    apns_team_id: str | None = None
    apns_topic: str | None = None  # the iOS app's bundle ID
    apns_send: Any = None  # (url, headers, body) -> (status, text); the Worker's fetch
    release_store: Any = None  # R2 release bucket adapter (manifest, size, keys)
    ci_verifier: Any = None  # JwtVerifier for GitHub Actions OIDC tokens
    ci_repository: str | None = None  # OWNER/REPO whose release workflow may upload
    http_post: Any = None  # (url, headers, body) -> (status, text): outbound webhooks
    post_form: Any = None  # (url, headers, form) -> JSON: MalwareBazaar

    @property
    def max_batch(self) -> int:
        return 8 if self.profile == "free" else 25


@dataclass
class Ctx:
    req: Request
    db: Database
    request_id: str
    params: dict[str, str]
    match: dict[str, str]
    actor: dict[str, Any] = field(default_factory=dict)
    max_body: int = MAX_BODY_BYTES
    _body: Any = None

    def body(self) -> Any:
        if self._body is None:
            self._body = parse_json_body(self.req, self.max_body)
        return self._body


Handler = Callable[["App", Ctx], Awaitable[Response]]


@dataclass(frozen=True)
class Route:
    method: str
    pattern: re.Pattern[str]
    handler: Handler
    actor: str  # public | enrol | device | human
    roles: frozenset[str] = ALL_ROLES
    admit: bool = True  # device hourly admission; live-shell traffic is bounded per session instead
    max_body: int = MAX_BODY_BYTES


ROUTES: list[Route] = []


def route(method: str, path: str, actor: str, roles: frozenset[str] = ALL_ROLES, *, admit: bool = True, max_body: int = MAX_BODY_BYTES):
    def deco(fn: Handler) -> Handler:
        ROUTES.append(Route(method, re.compile("^/api/v1" + path + "$"), fn, actor, roles, admit, max_body))
        return fn

    return deco


class App:
    def __init__(self, config: Config, *, binding: Any, clock: Clock, verifier: JwtVerifier | None) -> None:
        self.config = config
        self.binding = binding
        self.clock = clock
        self.verifier = verifier

    async def handle(self, req: Request) -> Response:
        request_id = new_id()
        try:
            return await self._dispatch(req, request_id)
        except ApiError as err:
            return error_response(err, request_id)
        except Exception as exc:  # never leak internals (REQ-CLD-014, threat model)
            print(f"internal error request_id={request_id} type={type(exc).__name__}")
            return error_response(ApiError(500, "internal", "internal error"), request_id)

    async def _dispatch(self, req: Request, request_id: str) -> Response:
        method = req.method.upper()
        candidates = [r for r in ROUTES if r.pattern.match(req.path)]
        if not candidates:
            raise ApiError(404, "not_found", "no such route")
        r = next((c for c in candidates if c.method == method), None)
        if r is None:
            raise ApiError(405, "method_not_allowed", "method not allowed")
        m = r.pattern.match(req.path)
        assert m is not None
        # Request-scoped database context (REQ-CLD-006).
        ctx = Ctx(req=req, db=Database.from_binding(self.binding), request_id=request_id, params=parse_query(req.query_string),
                  match=m.groupdict(), max_body=r.max_body)
        if r.actor == "device":
            await self._auth_device(ctx, admit=r.admit)
        elif r.actor == "human":
            await self._auth_human(ctx, r.roles, method)
        return await r.handler(self, ctx)

    async def _auth_device(self, ctx: Ctx, *, admit: bool = True) -> None:
        auth = ctx.req.headers.get("authorization", "")
        if not auth.startswith("Bearer "):
            raise unauthenticated()
        device = await DeviceService(ctx.db, self.clock).authenticate_device(auth[7:].strip())
        if admit:
            await self._admit(ctx.db, device["id"])
        ctx.actor = {"type": "device", "device": device, "credential": auth[7:].strip()}

    async def _admit(self, db: Database, device_id: str) -> None:
        """Per-device hourly admission control before expensive work (REQ-CLD-013)."""
        now = self.clock.now_dt()
        window = now.replace(minute=0, second=0, microsecond=0)
        window_start = fmt(window)
        row = await db.table("device_admission").where("device_id", device_id).where("window_start", window_start).first()
        if row is not None and row["requests"] >= self.config.admission_per_hour:
            retry = int((window + timedelta(hours=1) - now).total_seconds()) + 1
            raise ApiError(429, "throttled", "device request budget exhausted for this hour", retry_after=retry)
        async with db.atomic():
            await db.table("device_admission").insert_or_ignore({"device_id": device_id, "window_start": window_start, "requests": 0})
            await db.table("device_admission").where("device_id", device_id).where("window_start", window_start).increment("requests", 1)

    async def _auth_human(self, ctx: Ctx, roles: frozenset[str], method: str) -> None:
        if self.verifier is None:
            raise ApiError(503, "auth_unavailable", "identity verification is not configured")
        token = ctx.req.headers.get("cf-access-jwt-assertion")
        if not token:
            auth = ctx.req.headers.get("authorization", "")
            token = auth[7:].strip() if auth.startswith("Bearer ") else None
        if not token:
            raise unauthenticated()
        try:
            claims = await self.verifier.verify(token)
        except JwtError as e:
            if e.code == "jwks_unavailable":
                raise ApiError(503, "auth_unavailable", "identity provider keys unavailable", retry_after=30) from None
            raise unauthenticated() from None
        if method in UNSAFE:
            self._check_csrf(ctx.req)
        membership = await self.admin(ctx).resolve_membership(claims, request_id=ctx.request_id)
        if membership["role"] not in roles:
            raise forbidden()
        ctx.actor = {"type": "human", "membership": membership, "claims": claims}

    def _check_csrf(self, req: Request) -> None:
        # Access sessions travel in cookies, so cookie-borne mutations need CSRF
        # protection: a custom header (forces a CORS preflight, which we never
        # grant) plus same-origin Origin / Sec-Fetch-Site checks.
        if req.headers.get("x-hachiman-csrf") != "1":
            raise ApiError(403, "csrf", "missing CSRF header")
        origin = req.headers.get("origin")
        if origin is not None and origin != self.config.app_origin:
            raise ApiError(403, "csrf", "cross-origin request rejected")
        site = req.headers.get("sec-fetch-site")
        if site is not None and site not in ("same-origin", "none"):
            raise ApiError(403, "csrf", "cross-site request rejected")

    # ---------------------------------------------------------- services

    def devices(self, ctx: Ctx) -> DeviceService:
        return DeviceService(ctx.db, self.clock)

    def admin(self, ctx: Ctx) -> AdminService:
        issuer = self.config.access_issuer or ""
        return AdminService(
            ctx.db, self.clock, bootstrap_subject=self.config.bootstrap_admin_subject,
            bootstrap_email=self.config.bootstrap_admin_email,
            email_trusted=issuer.startswith("https://") and issuer.endswith(".cloudflareaccess.com"),
        )

    def attest(self, ctx: Ctx) -> AttestService:
        from auth.apple_roots import APP_ATTEST_ROOT_PEM

        return AttestService(ctx.db, self.clock, app_id=self.config.app_attest_app_id,
                             root_pem=self.config.app_attest_root_pem or APP_ATTEST_ROOT_PEM,
                             allow_development=self.config.app_attest_allow_development)

    def commands(self, ctx: Ctx) -> CommandService:
        return CommandService(ctx.db, self.clock, deployment_id=self.config.deployment_id,
                              key_id=self.config.action_key_id, seed=self.config.action_signing_seed)

    def policies(self, ctx: Ctx) -> PolicyService:
        if not self.config.deployment_root_keys or not self.config.deployment_id:
            raise ApiError(503, "policy_channel_not_configured", "the deployment policy channel has no pinned root keys")
        return PolicyService(ctx.db, self.clock, scope=self.config.deployment_id, root_keys=self.config.deployment_root_keys)


def ok(ctx: Ctx, payload: Any, status: int = 200, extra: dict[str, str] | None = None) -> Response:
    return json_response(status, payload, ctx.request_id, extra)


def member_id(ctx: Ctx) -> str:
    return str(ctx.actor["membership"]["id"])


# ------------------------------------------------------------------ routes


@route("GET", "/health", "public")
async def health(app: App, ctx: Ctx) -> Response:
    return ok(ctx, {"status": "ok"})


@route("GET", "/me", "human")
async def me(app: App, ctx: Ctx) -> Response:
    m = ctx.actor["membership"]
    return ok(ctx, {"id": m["id"], "role": m["role"], "email": m.get("email"), "deployment_id": app.config.deployment_id, "profile": app.config.profile})


@route("POST", "/enrolment-tokens", "human", ADMIN)
async def create_enrolment_token(app: App, ctx: Ctx) -> Response:
    body = ctx.body()
    if not isinstance(body, dict) or set(body) - {"label"}:
        raise ApiError(422, "schema_error", "body may contain label")
    out = await app.devices(ctx).create_enrolment_token(creator_id=member_id(ctx), label=body.get("label"), request_id=ctx.request_id)
    return ok(ctx, out, 201)


@route("POST", "/devices/enrol", "public")
async def enrol(app: App, ctx: Ctx) -> Response:
    b = ctx.body()
    if not isinstance(b, dict) or set(b) != {"token", "platform", "os_version", "agent_version"}:
        raise ApiError(422, "schema_error", "body must contain token, platform, os_version, agent_version")
    out = await app.devices(ctx).enrol(b["token"], platform=b["platform"], os_version=b["os_version"], agent_version=b["agent_version"], request_id=ctx.request_id)
    return ok(ctx, out, 201)


@route("POST", "/device/heartbeat", "device")
async def heartbeat(app: App, ctx: Ctx) -> Response:
    out = await IngestionService(ctx.db, app.clock, max_batch=app.config.max_batch).heartbeat(ctx.actor["device"], ctx.body(), request_id=ctx.request_id)
    # iOS: the report counts as genuine only if the attested app key signed these exact bytes.
    integrity = await app.attest(ctx).check_report(ctx.actor["device"], ctx.req.body, ctx.req.headers.get("x-hachiman-assertion"))
    if integrity != "not_applicable":
        out = {**out, "integrity": integrity}
    return ok(ctx, out)


@route("GET", "/device/attest/challenge", "device")
async def attest_challenge(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await app.attest(ctx).issue_challenge(ctx.actor["device"]))


@route("POST", "/device/attest", "device")
async def attest_key(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await app.attest(ctx).attest(ctx.actor["device"], ctx.body(), request_id=ctx.request_id))


def notifications(app: App, ctx: Ctx) -> NotificationService:
    return NotificationService(ctx.db, app.clock, post=app.config.http_post, console_url=app.config.app_origin)


@route("POST", "/device/alerts/batch", "device")
async def alerts_batch(app: App, ctx: Ctx) -> Response:
    queued: list[str] = []

    async def on_new_alert(device: dict[str, Any], alert: dict[str, Any], request_id: str) -> None:
        # 1. Known-good software an admin excepted: a false positive, nothing else happens.
        if await ExceptionService(ctx.db, app.clock).apply(device, alert) is not None:
            return
        # 2. Tell people. 3. Contain, if the policy says so.
        queued.extend(await notifications(app, ctx).enqueue(alert["alert_id"], alert["severity"]))
        await auto_respond(device, alert, request_id)

    async def auto_respond(device: dict[str, Any], alert: dict[str, Any], request_id: str) -> None:
        # Policy-driven containment: the same signed command an admin would send.
        sha = alert.get("target_sha256")
        if device["platform"] != "macos" or not sha:
            return
        payload = await GroupPolicyService(ctx.db, app.clock).effective_payload(device, deployment_id=app.config.deployment_id)
        mode = payload["settings"].get("auto_response", {}).get(alert["rule_id"])
        if mode not in ("contain", "contain_and_quarantine"):
            return
        try:
            commands = app.commands(ctx)
        except ApiError:
            return  # no signing key: automation can't act (the alert still stands)
        await commands.issue_automated(device["id"], "contain_executable", {"sha256": sha, "quarantine": mode == "contain_and_quarantine"},
                                       reason=f"automatic response to {alert['rule_id']}", request_id=request_id)

    out = await IngestionService(ctx.db, app.clock, max_batch=app.config.max_batch, on_new_alert=on_new_alert).ingest_alerts(
        ctx.actor["device"], ctx.body(), request_id=ctx.request_id)
    if queued:
        # Best effort now; the cron job retries anything that didn't go out.
        await notifications(app, ctx).deliver(only=queued, limit=SEND_NOW)
    return ok(ctx, out)


@route("GET", "/device/policy", "device")
async def device_policy(app: App, ctx: Ctx) -> Response:
    out = await app.policies(ctx).device_fetch(ctx.params, if_none_match=ctx.req.headers.get("if-none-match"))
    if out is None:
        return json_response(304, None, ctx.request_id)
    extra = {"etag": out["etag"]} if out.get("etag") else None
    return ok(ctx, out, extra=extra)


@route("POST", "/device/credential/rotate", "device")
async def rotate(app: App, ctx: Ctx) -> Response:
    out = await app.devices(ctx).rotate_credential(ctx.actor["device"]["id"], ctx.actor["credential"], request_id=ctx.request_id)
    return ok(ctx, out)


@route("GET", "/devices", "human")
async def list_devices(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await app.admin(ctx).list_devices(ctx.params))


@route("GET", "/devices/" + UUID, "human")
async def get_device(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await app.admin(ctx).get_device(ctx.match["id"]))


@route("POST", "/devices/" + UUID + "/revoke", "human", ADMIN)
async def revoke(app: App, ctx: Ctx) -> Response:
    await app.devices(ctx).revoke_device(ctx.match["id"], actor_id=member_id(ctx), request_id=ctx.request_id)
    return ok(ctx, {"id": ctx.match["id"], "status": "revoked"})


@route("GET", "/alerts", "human")
async def list_alerts(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await AlertService(ctx.db, app.clock).list_alerts(ctx.params))


@route("GET", "/alerts/" + UUID, "human")
async def get_alert(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await AlertService(ctx.db, app.clock).get_alert(ctx.match["id"]))


@route("GET", "/alerts/" + UUID + "/related", "human")
async def related_alerts(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await AlertService(ctx.db, app.clock).related(ctx.match["id"]))


@route("PATCH", "/alerts/" + UUID, "human", WRITERS)
async def patch_alert(app: App, ctx: Ctx) -> Response:
    out = await AlertService(ctx.db, app.clock).update_disposition(ctx.match["id"], ctx.body(), actor_id=member_id(ctx), request_id=ctx.request_id)
    return ok(ctx, out)


@route("POST", "/alerts/" + UUID + "/notes", "human", WRITERS)
async def add_note(app: App, ctx: Ctx) -> Response:
    out = await AlertService(ctx.db, app.clock).add_note(ctx.match["id"], ctx.body(), author_id=member_id(ctx), request_id=ctx.request_id)
    return ok(ctx, out, 201)


@route("GET", "/overview", "human")
async def overview(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await OverviewService(ctx.db, app.clock).overview())


@route("GET", "/incidents", "human")
async def list_incidents(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await IncidentService(ctx.db, app.clock).list_incidents(ctx.params))


@route("GET", "/incidents/" + UUID, "human")
async def get_incident(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await IncidentService(ctx.db, app.clock).get_incident(ctx.match["id"]))


@route("PATCH", "/incidents/" + UUID + "/status", "human", WRITERS)
async def patch_incident(app: App, ctx: Ctx) -> Response:
    out = await IncidentService(ctx.db, app.clock).update_status(ctx.match["id"], ctx.body(), actor_id=member_id(ctx), request_id=ctx.request_id)
    return ok(ctx, out)


@route("GET", "/policies", "human")
async def list_policies(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await app.policies(ctx).list_policies())


@route("POST", "/policies", "human", ADMIN)
async def register_policy(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await app.policies(ctx).register(ctx.body(), actor_id=member_id(ctx), request_id=ctx.request_id), 201)


@route("GET", "/audit", "human", ADMIN)
async def list_audit(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await app.admin(ctx).list_audit(ctx.params))


@route("GET", "/memberships", "human", ADMIN)
async def list_memberships(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await app.admin(ctx).list_memberships())


@route("POST", "/memberships", "human", ADMIN)
async def create_membership(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await app.admin(ctx).create_membership(ctx.body(), actor_id=member_id(ctx), request_id=ctx.request_id), 201)


@route("PATCH", "/memberships/" + UUID, "human", ADMIN)
async def update_membership(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await app.admin(ctx).update_membership(ctx.match["id"], ctx.body(), actor_id=member_id(ctx), request_id=ctx.request_id))


@route("GET", "/groups", "human")
async def list_groups(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await GroupService(ctx.db, app.clock).list_groups())


@route("POST", "/groups", "human", ADMIN)
async def create_group(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await GroupService(ctx.db, app.clock).create(ctx.body(), actor_id=member_id(ctx), request_id=ctx.request_id), 201)


@route("PATCH", "/groups/" + UUID, "human", ADMIN)
async def update_group(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await GroupService(ctx.db, app.clock).update(ctx.match["id"], ctx.body(), actor_id=member_id(ctx), request_id=ctx.request_id))


@route("DELETE", "/groups/" + UUID, "human", ADMIN)
async def delete_group(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await GroupService(ctx.db, app.clock).delete(ctx.match["id"], actor_id=member_id(ctx), request_id=ctx.request_id))


@route("PUT", "/devices/" + UUID + "/group", "human", ADMIN)
async def assign_group(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await GroupService(ctx.db, app.clock).assign(ctx.match["id"], ctx.body(), actor_id=member_id(ctx), request_id=ctx.request_id))


@route("POST", "/devices/" + UUID + "/actions", "human", ADMIN)
async def issue_action(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await app.commands(ctx).issue(ctx.match["id"], ctx.body(), actor_id=member_id(ctx), request_id=ctx.request_id), 201)


@route("GET", "/devices/" + UUID + "/actions", "human")
async def list_actions(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await app.commands(ctx).list_for_device(ctx.match["id"], ctx.params))


@route("POST", "/groups/" + UUID + "/actions", "human", ADMIN)
async def issue_group_action(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await app.commands(ctx).issue_to_group(ctx.match["id"], ctx.body(), actor_id=member_id(ctx), request_id=ctx.request_id), 201)


@route("GET", "/actions/" + UUID, "human")
async def get_action(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await app.commands(ctx).get(ctx.match["id"]))


@route("POST", "/actions/" + UUID + "/cancel", "human", ADMIN)
async def cancel_action(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await app.commands(ctx).cancel(ctx.match["id"], actor_id=member_id(ctx), request_id=ctx.request_id))


@route("GET", "/device/action-key", "device")
async def device_action_key(app: App, ctx: Ctx) -> Response:
    return ok(ctx, app.commands(ctx).public_key())


@route("GET", "/device/commands", "device")
async def device_commands(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await app.commands(ctx).poll(ctx.actor["device"]))


@route("POST", "/device/commands/" + UUID + "/result", "device", max_body=LARGE_BODY_BYTES)
async def device_command_result(app: App, ctx: Ctx) -> Response:
    out = await app.commands(ctx).report(ctx.actor["device"], ctx.match["id"], ctx.body(), request_id=ctx.request_id)
    action, output = out.pop("action", None), out.pop("output", None)
    if action == "collect_software" and out["status"] == "succeeded":
        # Keep the app list for vulnerability matching.
        await VulnerabilityService(ctx.db, app.clock).save_inventory(ctx.actor["device"]["id"], output)
    return ok(ctx, out)


@route("GET", "/rules", "human")
async def rule_catalog(app: App, ctx: Ctx) -> Response:
    return ok(ctx, GroupPolicyService.catalog())


@route("GET", "/group-policies", "human")
async def list_group_policies(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await GroupPolicyService(ctx.db, app.clock).list())


@route("PUT", "/group-policies/(?P<scope>default|[0-9a-f-]{36})", "human", ADMIN)
async def update_group_policy(app: App, ctx: Ctx) -> Response:
    out = await GroupPolicyService(ctx.db, app.clock).update(ctx.match["scope"], ctx.body(), actor_id=member_id(ctx), request_id=ctx.request_id)
    return ok(ctx, out)


@route("GET", "/device/config", "device")
async def device_config(app: App, ctx: Ctx) -> Response:
    commands = app.commands(ctx)  # 503 when the signing key isn't configured
    payload = await GroupPolicyService(ctx.db, app.clock).effective_payload(ctx.actor["device"], deployment_id=app.config.deployment_id)
    return ok(ctx, commands.sign_config(payload))


STEP_UP_SECONDS = 600


def require_recent_sign_in(ctx: Ctx) -> None:
    """Step-up for live shell: the identity provider must have issued the admin's
    token within the last 10 minutes (Access re-authentication)."""
    iat = ctx.actor.get("claims", {}).get("iat")
    if not isinstance(iat, (int, float)) or iat < time.time() - STEP_UP_SECONDS:
        raise ApiError(401, "reauthentication_required", "sign in again to open a live shell")


def shell(app: App, ctx: Ctx) -> ShellService:
    return ShellService(ctx.db, app.clock, app.commands(ctx))


@route("POST", "/devices/" + UUID + "/shell-sessions", "human", ADMIN)
async def open_shell(app: App, ctx: Ctx) -> Response:
    require_recent_sign_in(ctx)
    return ok(ctx, await shell(app, ctx).open(ctx.match["id"], ctx.body(), actor_id=member_id(ctx), request_id=ctx.request_id), 201)


@route("GET", "/shell-sessions/" + UUID, "human", ADMIN)
async def get_shell(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await shell(app, ctx).get(ctx.match["id"]))


@route("POST", "/shell-sessions/" + UUID + "/input", "human", ADMIN)
async def shell_input(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await shell(app, ctx).send_input(ctx.match["id"], ctx.body(), actor_id=member_id(ctx)))


@route("GET", "/shell-sessions/" + UUID + "/output", "human", ADMIN)
async def shell_output(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await shell(app, ctx).output(ctx.match["id"], ctx.params))


@route("POST", "/shell-sessions/" + UUID + "/close", "human", ADMIN)
async def close_shell(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await shell(app, ctx).close(ctx.match["id"], actor_id=member_id(ctx), request_id=ctx.request_id))


@route("GET", "/shell-sessions/" + UUID + "/transcript", "human", ADMIN)
async def shell_transcript(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await shell(app, ctx).transcript(ctx.match["id"], ctx.params))


async def _session_bound(app: App, ctx: Ctx, op: Callable[[], Awaitable[Any]]) -> Response:
    """Live-shell device traffic skips the hourly budget only for a real session the
    device owns; requests for unknown or foreign sessions are charged as usual."""
    try:
        return ok(ctx, await op())
    except ApiError as e:
        if e.status == 404:
            await app._admit(ctx.db, ctx.actor["device"]["id"])
        raise


@route("GET", "/device/shell/" + UUID + "/input", "device", admit=False)
async def device_shell_input(app: App, ctx: Ctx) -> Response:
    return await _session_bound(app, ctx, lambda: shell(app, ctx).device_input(ctx.actor["device"], ctx.match["id"], ctx.params))


@route("POST", "/device/shell/" + UUID + "/output", "device", admit=False)
async def device_shell_output(app: App, ctx: Ctx) -> Response:
    return await _session_bound(app, ctx, lambda: shell(app, ctx).device_output(ctx.actor["device"], ctx.match["id"], ctx.body()))


def hunts(app: App, ctx: Ctx) -> HuntService:
    return HuntService(ctx.db, app.clock, app.commands(ctx), profile=app.config.profile)


@route("POST", "/hunts", "human", ADMIN)
async def create_hunt(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await hunts(app, ctx).create(ctx.body(), actor_id=member_id(ctx), request_id=ctx.request_id), 201)


@route("GET", "/hunts", "human")
async def list_hunts(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await hunts(app, ctx).list(ctx.params))


@route("GET", "/hunts/" + UUID, "human")
async def get_hunt(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await hunts(app, ctx).get(ctx.match["id"]))


@route("POST", "/device/unenrol", "device")
async def device_self_unenrol(app: App, ctx: Ctx) -> Response:
    """A local admin unenrolled this Mac: revoke its credential and record it, so the
    console shows a deliberate unenrolment rather than an agent that just went quiet."""
    body = ctx.body()
    if not isinstance(body, dict) or set(body) - {"reason"}:
        raise ApiError(422, "schema_error", "body may contain reason")
    device = ctx.actor["device"]
    await app.devices(ctx).revoke_device(device["id"], actor_id=device["id"], request_id=ctx.request_id, actor_type="device",
                                         action="device.self_unenrol")
    return ok(ctx, {"id": device["id"], "status": "revoked"})


# ------------------------------------------------------------------ content lists (ad rules, malicious hosts)

IDX = "(?P<idx>[0-9]{1,3})"


@route("GET", "/content-lists", "human", ADMIN)
async def content_lists(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await ContentListService(ctx.db, app.clock, None).overview(feed_configured=bool(app.config.abusech_auth_key)))


@route("POST", "/content-lists/(?P<name>[a-z]{1,32})", "human", ADMIN)
async def create_content_list(app: App, ctx: Ctx) -> Response:
    svc = ContentListService(ctx.db, app.clock, app.commands(ctx))  # 503 without the signing key: nothing could be published
    return ok(ctx, await svc.create(ctx.match["name"], ctx.body(), actor_id=member_id(ctx), request_id=ctx.request_id), 201)


@route("PUT", "/content-lists/" + UUID + "/chunks/" + IDX, "human", ADMIN, max_body=LARGE_BODY_BYTES)
async def put_content_chunk(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await ContentListService(ctx.db, app.clock, None).put_chunk(ctx.match["id"], int(ctx.match["idx"]), ctx.body()))


@route("POST", "/content-lists/" + UUID + "/publish", "human", ADMIN)
async def publish_content_list(app: App, ctx: Ctx) -> Response:
    svc = ContentListService(ctx.db, app.clock, app.commands(ctx))
    return ok(ctx, await svc.publish(ctx.match["id"], actor_id=member_id(ctx), request_id=ctx.request_id))


@route("GET", "/device/lists", "device")
async def device_lists(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await ContentListService(ctx.db, app.clock, None).device_index())


@route("GET", "/device/lists/" + UUID + "/chunks/" + IDX, "device")
async def device_list_chunk(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await ContentListService(ctx.db, app.clock, None).device_chunk(ctx.match["id"], int(ctx.match["idx"])))


@route("GET", "/device/threat-hosts", "device")
async def device_threat_hosts(app: App, ctx: Ctx) -> Response:
    svc = ContentListService(ctx.db, app.clock, app.commands(ctx))
    return ok(ctx, await svc.threat_page(ctx.actor["device"]["id"], ctx.params.get("after")))


# ------------------------------------------------------------------ on-demand scans (iOS silent push)


def push(app: App, ctx: Ctx) -> PushService:
    c = app.config
    signer = None
    if c.apns_auth_key and c.apns_key_id and c.apns_team_id:
        try:
            signer = ApnsSigner(key_pem=c.apns_auth_key, key_id=c.apns_key_id, team_id=c.apns_team_id)
        except ValueError:
            print("apns key rejected")  # never the key itself
    return PushService(ctx.db, app.clock, signer=signer, topic=c.apns_topic, send=c.apns_send)


@route("POST", "/device/push-token", "device")
async def device_push_token(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await push(app, ctx).register(ctx.actor["device"], ctx.body()))


@route("POST", "/devices/" + UUID + "/scan", "human", ADMIN)
async def scan_device(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await push(app, ctx).scan_device(ctx.match["id"], actor_id=member_id(ctx), request_id=ctx.request_id))


@route("POST", "/scans", "human", ADMIN)
async def scan_fleet(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await push(app, ctx).scan_fleet(ctx.body(), actor_id=member_id(ctx), request_id=ctx.request_id))


# ------------------------------------------------------------------ Mac agent self-update

VERSION = r"(?P<version>[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})"

@route("GET", "/agent-releases", "human", ADMIN)
async def agent_releases(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await AgentUpdateService(ctx.db, app.clock, None, app.config.release_store).overview())


@route("POST", "/agent-releases", "human", ADMIN)
async def register_agent_release(app: App, ctx: Ctx) -> Response:
    svc = AgentUpdateService(ctx.db, app.clock, None, app.config.release_store)
    return ok(ctx, await svc.register(ctx.body(), actor_id=member_id(ctx), request_id=ctx.request_id), 201)


@route("GET", "/device/agent-releases/" + VERSION, "device")
async def device_agent_release(app: App, ctx: Ctx) -> Response:
    key, size = await AgentUpdateService(ctx.db, app.clock, None, app.config.release_store).device_archive(ctx.actor["device"], ctx.match["version"])
    return Response(200, b"", {"content-type": "application/gzip", "content-length": str(size), "cache-control": "no-store",
                               "x-request-id": ctx.request_id}, stream_key=key)


@route("POST", "/agent-releases/" + VERSION + "/deploy", "human", ADMIN)
async def deploy_agent_release(app: App, ctx: Ctx) -> Response:
    svc = AgentUpdateService(ctx.db, app.clock, app.commands(ctx))
    return ok(ctx, await svc.deploy(ctx.match["version"], ctx.body(), actor_id=member_id(ctx), request_id=ctx.request_id))


@route("PUT", "/agent-updates/config", "human", ADMIN)
async def configure_agent_updates(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await AgentUpdateService(ctx.db, app.clock, None).set_config(ctx.body(), actor_id=member_id(ctx), request_id=ctx.request_id))


@route("PUT", "/device/ci/agent-releases/" + VERSION + "/(?P<kind>archive|manifest)", "public", max_body=4096)
async def ci_upload_release(app: App, ctx: Ctx) -> Response:
    """Release workflow upload (GitHub OIDC). The archive body is streamed to R2 by the
    Worker entry, never read here; the manifest is small and validated here."""
    svc = CiReleaseService(ctx.db, app.clock, verifier=app.config.ci_verifier, repository=app.config.ci_repository,
                           store=app.config.release_store)
    kind = ctx.match["kind"]
    target = await svc.target(ctx.req.headers, ctx.match["version"], kind, ctx.req.body if kind == "manifest" else b"",
                              request_id=ctx.request_id)
    return Response(201, json.dumps({"stored": target["key"]}).encode(), {"content-type": "application/json", "x-request-id": ctx.request_id},
                    upload=target)


# ------------------------------------------------------------------ alert delivery and exceptions

@route("GET", "/notification-channels", "human", ADMIN)
async def list_channels(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await notifications(app, ctx).list())


@route("POST", "/notification-channels", "human", ADMIN)
async def create_channel(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await notifications(app, ctx).create(ctx.body(), actor_id=member_id(ctx), request_id=ctx.request_id), 201)


@route("PATCH", "/notification-channels/" + UUID, "human", ADMIN)
async def update_channel(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await notifications(app, ctx).update(ctx.match["id"], ctx.body(), actor_id=member_id(ctx), request_id=ctx.request_id))


@route("DELETE", "/notification-channels/" + UUID, "human", ADMIN)
async def delete_channel(app: App, ctx: Ctx) -> Response:
    await notifications(app, ctx).delete(ctx.match["id"], actor_id=member_id(ctx), request_id=ctx.request_id)
    return ok(ctx, {"deleted": True})


@route("POST", "/notification-channels/" + UUID + "/test", "human", ADMIN)
async def test_channel(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await notifications(app, ctx).test(ctx.match["id"]))


@route("GET", "/alert-exceptions", "human")
async def list_exceptions(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await ExceptionService(ctx.db, app.clock).list())


@route("POST", "/alert-exceptions", "human", ADMIN)
async def create_exception(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await ExceptionService(ctx.db, app.clock).create(ctx.body(), actor_id=member_id(ctx), request_id=ctx.request_id), 201)


@route("DELETE", "/alert-exceptions/" + UUID, "human", ADMIN)
async def delete_exception(app: App, ctx: Ctx) -> Response:
    await ExceptionService(ctx.db, app.clock).delete(ctx.match["id"], actor_id=member_id(ctx), request_id=ctx.request_id)
    return ok(ctx, {"deleted": True})


# ------------------------------------------------------------------ file reputation (known-malware hashes)

@route("GET", "/device/malware-hashes", "device")
async def device_malware_hashes(app: App, ctx: Ctx) -> Response:
    if ctx.actor["device"]["platform"] != "macos":
        raise ApiError(404, "not_found", "not found")
    return ok(ctx, await malware_page(ctx.db, app.clock, app.commands(ctx), ctx.actor["device"]["id"], ctx.params.get("after")))


@route("GET", "/malware-hashes/status", "human")
async def malware_status(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await MalwareFeed(ctx.db, app.clock, auth_key=app.config.abusech_auth_key, post_form=None).status())


# ------------------------------------------------------------------ known-exploited vulnerabilities

@route("GET", "/devices/" + UUID + "/vulnerabilities", "human")
async def device_vulnerabilities(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await VulnerabilityService(ctx.db, app.clock).for_device(ctx.match["id"]))


@route("GET", "/vulnerabilities", "human")
async def fleet_vulnerabilities(app: App, ctx: Ctx) -> Response:
    return ok(ctx, await VulnerabilityService(ctx.db, app.clock).fleet())
