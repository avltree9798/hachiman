"""App Attest end to end through the API: attest once, then every iOS report must carry an assertion."""

import base64
import datetime
import hashlib
import json

import pytest

from api.app import App, Config
from auth.jwt import JwksCache, JwtVerifier
from common import FixedClock
from services.ingestion import derive_status
from test_api import ORIGIN, call, human
from test_app_attest import APP_ID, Chain
from test_auth import AUD, ISS, KEY, FakeFetcher, jwk

b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731


@pytest.fixture
def clock():
    return FixedClock("2026-11-28T12:00:00.000000Z")


@pytest.fixture
def chain():
    return Chain()


@pytest.fixture
def app(d1, clock, chain):
    cfg = Config(deployment_id="dep", deployment_root_keys={}, app_origin=ORIGIN, bootstrap_admin_subject="boss", admission_per_hour=1000,
                 app_attest_app_id=APP_ID, app_attest_allow_development=True, app_attest_root_pem=chain.root_pem)
    verifier = JwtVerifier(issuer=ISS, audience=AUD, jwks=JwksCache("u", FakeFetcher([jwk(KEY, "k1")])))
    return App(cfg, binding=d1, clock=clock, verifier=verifier)


async def enrol_ios(app):
    st, tok, _ = await call(app, "POST", "/api/v1/enrolment-tokens", body={}, token=human("boss"))
    st, out, _ = await call(app, "POST", "/api/v1/devices/enrol", body={"token": tok["token"], "platform": "ios", "os_version": "26.1", "agent_version": "1.0.0"})
    return out


HB = {"schema_version": 1, "platform": "ios", "agent_version": "1.0.0", "os_version": "26.1", "protection_status": "protected",
      "reason_codes": [], "connectivity": "online", "counters": {}, "coverage": {}, "posture": {"risk_level": "no_issues_found", "findings": 0}}


async def challenge(app, cred):
    st, out, _ = await call(app, "GET", "/api/v1/device/attest/challenge", device=cred)
    assert st == 200, out
    return base64.b64decode(out["challenge"])


async def attest(app, chain, cred):
    c = await challenge(app, cred)
    return await call(app, "POST", "/api/v1/device/attest", device=cred,
                      body={"key_id": b64(chain.key_id), "attestation": b64(chain.attestation(c))})


async def heartbeat(app, chain, cred, counter, *, tamper=False, assertion=True):
    raw = json.dumps(HB, separators=(",", ":")).encode()
    headers = {}
    if assertion:
        c = await challenge(app, cred)
        signed = raw + (b" " if tamper else b"")
        # Client data = SHA-256(challenge) || SHA-256(exact body bytes).
        headers = {"x-hachiman-assertion": b64(chain.assertion(hashlib.sha256(c).digest() + hashlib.sha256(signed).digest(), counter))}
    from api.http import Request
    h = {"content-type": "application/json", "authorization": f"Bearer {cred}", **headers}
    resp = await app.handle(Request("POST", "/api/v1/device/heartbeat", "", h, raw))
    return resp.status


async def device_view(app, device_id):
    st, d, _ = await call(app, "GET", f"/api/v1/devices/{device_id}", token=human("boss"))
    return d


async def test_attested_device_with_valid_assertions_is_verified(app, chain):
    dev = await enrol_ios(app)
    st, out, _ = await attest(app, chain, dev["credential"])
    assert st == 200 and out["integrity"] == "attested" and out["environment"] == "development"
    assert await heartbeat(app, chain, dev["credential"], 1) == 200
    d = await device_view(app, dev["device_id"])
    assert d["integrity_state"] == "verified" and d["current_protection"] == "protected"


async def test_unverifiable_reports_put_the_device_at_risk(app, chain):
    dev = await enrol_ios(app)
    await attest(app, chain, dev["credential"])
    for kw, reason in [({"tamper": True}, "bad_signature"), ({"assertion": False}, "assertion_missing")]:
        assert await heartbeat(app, chain, dev["credential"], 2, **kw) == 200  # still recorded, never trusted
        d = await device_view(app, dev["device_id"])
        assert d["integrity_state"] == "failed" and d["integrity_reason"] == reason
        assert d["current_protection"] == "degraded" and "app_integrity_failed" in d["reason"]
    # Recovers with a correct, newer assertion.
    assert await heartbeat(app, chain, dev["credential"], 3) == 200
    assert (await device_view(app, dev["device_id"]))["integrity_state"] == "verified"
    # A replayed counter fails again.
    assert await heartbeat(app, chain, dev["credential"], 3) == 200
    assert (await device_view(app, dev["device_id"]))["integrity_reason"] == "counter_replayed"


async def test_never_attested_iphone_is_unverified_not_trusted(app, chain):
    dev = await enrol_ios(app)
    assert await heartbeat(app, chain, dev["credential"], 1, assertion=False) == 200
    d = await device_view(app, dev["device_id"])
    assert d["integrity_state"] == "unverified" and d["current_protection"] == "degraded" and "app_integrity_unverified" in d["reason"]


async def test_challenges_are_single_use_and_expire(app, chain, clock):
    dev = await enrol_ios(app)
    c = await challenge(app, dev["credential"])
    body = {"key_id": b64(chain.key_id), "attestation": b64(chain.attestation(c))}
    st, _, _ = await call(app, "POST", "/api/v1/device/attest", device=dev["credential"], body=body)
    assert st == 200
    st, out, _ = await call(app, "POST", "/api/v1/device/attest", device=dev["credential"], body=body)
    assert st == 422 and out["error"]["code"] == "challenge_invalid"
    c2 = await challenge(app, dev["credential"])
    clock.advance(minutes=6)
    st, out, _ = await call(app, "POST", "/api/v1/device/attest", device=dev["credential"],
                            body={"key_id": b64(chain.key_id), "attestation": b64(chain.attestation(c2))})
    assert st == 422 and out["error"]["code"] == "challenge_invalid"


async def test_bad_attestation_is_refused_and_audited(app, chain):
    dev = await enrol_ios(app)
    c = await challenge(app, dev["credential"])
    st, out, _ = await call(app, "POST", "/api/v1/device/attest", device=dev["credential"],
                            body={"key_id": b64(chain.key_id), "attestation": b64(chain.attestation(c, counter=4))})
    assert st == 422 and out["error"]["code"] == "attestation_rejected"
    d = await device_view(app, dev["device_id"])
    assert d["integrity_state"] == "failed" and d["integrity_reason"] == "counter_not_zero"
    st, audit, _ = await call(app, "GET", "/api/v1/audit", token=human("boss"))
    assert any(r["action"] == "device.attest" and r["outcome"] == "failure" for r in audit["items"])


async def test_macs_are_not_asked_for_app_attest(app, chain):
    st, tok, _ = await call(app, "POST", "/api/v1/enrolment-tokens", body={}, token=human("boss"))
    st, mac, _ = await call(app, "POST", "/api/v1/devices/enrol", body={"token": tok["token"], "platform": "macos", "os_version": "26.1", "agent_version": "1.0.0"})
    st, out, _ = await call(app, "GET", "/api/v1/device/attest/challenge", device=mac["credential"])
    assert st == 422


def test_derive_status_marks_integrity():
    base = {"platform": "ios", "status": "active", "last_seen_at": "2026-11-28T12:00:00.000000Z", "protection_status": "protected",
            "protection_reason": None, "integrity_state": "verified"}
    assert derive_status(base, now="2026-11-28T12:00:05.000000Z")["current_protection"] == "protected"
    s = derive_status(dict(base, integrity_state="failed"), now="2026-11-28T12:00:05.000000Z")
    assert s["current_protection"] == "degraded" and s["reason"] == "app_integrity_failed"
