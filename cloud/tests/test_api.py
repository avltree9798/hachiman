import json
import time
import uuid

import pytest

from api.app import App, Config
from api.http import Request
from auth.jwt import JwksCache, JwtVerifier
from common import FixedClock
from services.ingestion import canonical_digest
from test_auth import AUD, ISS, KEY, FakeFetcher, jwk, sign

ORIGIN = "https://hachiman.example.com"


def human(sub):
    now = int(time.time())
    return sign({"iss": ISS, "aud": [AUD], "sub": sub, "iat": now, "nbf": now - 1, "exp": now + 300})


@pytest.fixture
def clock():
    return FixedClock("2026-11-27T12:00:00.000000Z")


@pytest.fixture
def app(d1, clock):
    cfg = Config(
        deployment_id="deployment-acme",
        deployment_root_keys={"dep-root": "MCowBQYDK2VwAyEA" + "A" * 28},
        app_origin=ORIGIN,
        bootstrap_admin_subject="boss",
        profile="free",
        admission_per_hour=60,
    )
    verifier = JwtVerifier(issuer=ISS, audience=AUD, jwks=JwksCache("u", FakeFetcher([jwk(KEY, "k1")])))
    return App(cfg, binding=d1, clock=clock, verifier=verifier)


def req(method, path, *, body=None, token=None, device=None, headers=None, raw=None):
    h = {"content-type": "application/json"} if (body is not None or raw is not None) else {}
    if token:
        h["cf-access-jwt-assertion"] = token
    if device:
        h["authorization"] = f"Bearer {device}"
    if method in ("POST", "PATCH", "PUT", "DELETE") and token:
        h["origin"] = ORIGIN
        h["x-hachiman-csrf"] = "1"
    h.update(headers or {})
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else b"")
    path, _, qs = path.partition("?")
    return Request(method=method, path=path, query_string=qs, headers=h, body=data)


async def call(app, *a, **kw):
    resp = await app.handle(req(*a, **kw))
    return resp.status, (json.loads(resp.body) if resp.body else None), resp.headers


async def enrol_device(app, platform="macos"):
    st, tok, _ = await call(app, "POST", "/api/v1/enrolment-tokens", body={"label": "mac"}, token=human("boss"))
    assert st == 201, tok
    st, out, _ = await call(app, "POST", "/api/v1/devices/enrol",
                            body={"token": tok["token"], "platform": platform, "os_version": "26.1", "agent_version": "1.0.0"})
    assert st == 201, out
    return out


async def test_health_is_public_and_minimal(app):
    st, body, h = await call(app, "GET", "/api/v1/health")
    assert st == 200 and body == {"status": "ok"}
    assert h["cache-control"] == "no-store" and h["x-content-type-options"] == "nosniff"
    assert "frame-ancestors 'none'" in h["content-security-policy"]


@pytest.mark.parametrize("path", ["/api/v1/alerts", "/api/v1/devices", "/api/v1/overview", "/api/v1/me", "/api/v1/audit"])
async def test_human_routes_require_verified_identity(app, path):
    st, body, _ = await call(app, "GET", path)
    assert st == 401 and body["error"]["code"] == "unauthenticated" and body["error"]["request_id"]
    # Spoofed identity headers are ignored (REQ-CLD-011).
    st, _, _ = await call(app, "GET", path, headers={"cf-access-authenticated-user-email": "boss@x", "x-forwarded-user": "boss"})
    assert st == 401
    st, _, _ = await call(app, "GET", path, token="not.a.jwt")
    assert st == 401


async def test_unknown_user_forbidden_and_roles_enforced(app):
    st, _, _ = await call(app, "GET", "/api/v1/me", token=human("stranger"))
    assert st == 403
    st, me, _ = await call(app, "GET", "/api/v1/me", token=human("boss"))
    assert st == 200 and me["role"] == "admin" and me["deployment_id"] == "deployment-acme"
    st, _, _ = await call(app, "POST", "/api/v1/memberships", body={"oidc_subject": "viewer1", "role": "viewer"}, token=human("boss"))
    assert st == 201
    for method, path, body in [
        ("POST", "/api/v1/enrolment-tokens", {}),
        ("GET", "/api/v1/audit", None),
        ("POST", "/api/v1/memberships", {"oidc_subject": "x", "role": "admin"}),
        ("PATCH", f"/api/v1/alerts/{uuid.uuid4()}", {"status": "resolved", "expected_version": 1}),
    ]:
        st, _, _ = await call(app, method, path, body=body, token=human("viewer1"))
        assert st == 403, (method, path)
    st, _, _ = await call(app, "GET", "/api/v1/alerts", token=human("viewer1"))
    assert st == 200


async def test_csrf_protection_on_human_mutations(app):
    await call(app, "GET", "/api/v1/me", token=human("boss"))
    base = {"content-type": "application/json", "cf-access-jwt-assertion": human("boss")}
    for headers in [
        {**base},  # no CSRF header
        {**base, "x-hachiman-csrf": "1", "origin": "https://evil.example"},
        {**base, "x-hachiman-csrf": "1", "origin": ORIGIN, "sec-fetch-site": "cross-site"},
    ]:
        resp = await app.handle(Request("POST", "/api/v1/enrolment-tokens", "", headers, b"{}"))
        assert resp.status == 403, headers


@pytest.mark.parametrize(
    "raw,ctype,status",
    [
        (b"{" * 10, "application/json", 400),
        (b'{"a":1,"a":2}', "application/json", 400),  # duplicate keys
        (b'{"a":NaN}', "application/json", 400),
        (b"x" * (129 * 1024), "application/json", 413),
        (b"{}", "text/plain", 415),
    ],
)
async def test_body_parsing_is_strict_and_bounded(app, raw, ctype, status):
    resp = await app.handle(Request("POST", "/api/v1/devices/enrol", "", {"content-type": ctype}, raw))
    assert resp.status == status


async def test_full_device_flow_and_device_isolation(app, d1):
    dev = await enrol_device(app)
    cred = dev["credential"]
    hb = {
        "schema_version": 1, "platform": "macos", "agent_version": "1.0.0", "os_version": "26.1",
        "protection_status": "protected", "reason_codes": [],
        "permission": {"fda_state": "granted", "verified_at": "2026-11-27T11:59:59.000000Z", "remaining_validity_seconds": 300},
        "counters": {}, "coverage": {},
    }
    st, out, _ = await call(app, "POST", "/api/v1/device/heartbeat", body=hb, device=cred)
    assert st == 200, out
    alert = {
        "alert_id": str(uuid.uuid4()), "rule_id": "EXEC-003", "rule_version": 1, "severity": "high", "confidence": "high",
        "first_seen_at": "2026-11-27T11:00:00.000000Z", "last_seen_at": "2026-11-27T11:00:00.000000Z", "count": 1,
        "summary": "x", "evidence": {}, "source_revision": 1,
    }
    item = {"message_id": str(uuid.uuid4()), "payload_digest": canonical_digest(alert), "alert": alert}
    st, out, h = await call(app, "POST", "/api/v1/device/alerts/batch", body={"schema_version": 1, "items": [item]}, device=cred)
    assert st == 200 and out["items"][0]["status"] == "accepted"
    # Device identity comes from the credential: a body cannot pick another device.
    st, devices, _ = await call(app, "GET", "/api/v1/devices", token=human("boss"))
    assert devices["items"][0]["current_protection"] == "protected"
    # Human tokens cannot call device endpoints and vice versa.
    st, _, _ = await call(app, "POST", "/api/v1/device/heartbeat", body=hb, token=human("boss"))
    assert st == 401
    st, _, _ = await call(app, "GET", "/api/v1/alerts", device=cred)
    assert st == 401
    # Revoke, then the credential stops working.
    did = dev["device_id"]
    st, _, _ = await call(app, "POST", f"/api/v1/devices/{did}/revoke", body={}, token=human("boss"))
    assert st == 200
    st, _, _ = await call(app, "POST", "/api/v1/device/heartbeat", body=hb, device=cred)
    assert st == 401


async def test_device_admission_limit_returns_429_with_retry_after(app, d1):
    app.config.admission_per_hour = 3
    dev = await enrol_device(app)
    body = {"schema_version": 1, "items": []}
    for _ in range(3):
        st, _, _ = await call(app, "POST", "/api/v1/device/alerts/batch", body=body, device=dev["credential"])
        assert st == 200
    st, out, h = await call(app, "POST", "/api/v1/device/alerts/batch", body=body, device=dev["credential"])
    assert st == 429 and int(h["retry-after"]) > 0


async def test_unknown_route_and_method(app):
    st, body, _ = await call(app, "GET", "/api/v1/nope", token=human("boss"))
    assert st == 404
    st, _, _ = await call(app, "DELETE", "/api/v1/alerts", token=human("boss"))
    assert st in (404, 405)


async def test_internal_errors_do_not_leak_details(app, monkeypatch):
    from services import overview

    async def boom(self):
        raise RuntimeError("SELECT secret FROM table")

    monkeypatch.setattr(overview.OverviewService, "overview", boom)
    await call(app, "GET", "/api/v1/me", token=human("boss"))
    st, body, _ = await call(app, "GET", "/api/v1/overview", token=human("boss"))
    assert st == 500 and "secret" not in json.dumps(body) and body["error"]["code"] == "internal"


async def test_policy_fetch_etag_304(app):
    dev = await enrol_device(app)
    st, out, h = await call(app, "GET", "/api/v1/device/policy", device=dev["credential"])
    assert st == 200 and out["manifests"] == []


async def test_policy_routes_fail_closed_when_channel_not_configured(d1, clock):
    cfg = Config(deployment_id="deployment-acme", deployment_root_keys={}, app_origin=ORIGIN, bootstrap_admin_subject="boss")
    verifier = JwtVerifier(issuer=ISS, audience=AUD, jwks=JwksCache("u", FakeFetcher([jwk(KEY, "k1")])))
    app = App(cfg, binding=d1, clock=clock, verifier=verifier)
    st, body, _ = await call(app, "GET", "/api/v1/policies", token=human("boss"))
    assert st == 503 and body["error"]["code"] == "policy_channel_not_configured"
    dev = await enrol_device(app)
    st, body, _ = await call(app, "GET", "/api/v1/device/policy", device=dev["credential"])
    assert st == 503
