"""On-demand iPhone scans via APNs background pushes."""

import base64
import json

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from services import push as push_mod
from test_api import call, human
from test_commands import clock, enrol, make_app  # noqa: F401

KEY = ec.generate_private_key(ec.SECP256R1())
PEM = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
TOKEN = "ab" * 32


class FakeApns:
    def __init__(self, status=200, reason=None):
        self.calls, self.status, self.reason = [], status, reason

    async def __call__(self, url, headers, body):
        self.calls.append((url, headers, json.loads(body)))
        return self.status, json.dumps({"reason": self.reason}) if self.reason else ""


@pytest.fixture
def apns():
    push_mod._JWT_CACHE.clear()
    return FakeApns()


@pytest.fixture
def app(d1, clock, apns):
    return make_app(d1, clock, apns_auth_key=PEM, apns_key_id="ABC123DEFG", apns_team_id="W6RB25ZNB7",
                    apns_topic="uk.co.avltree9798.hachiman.companion", apns_send=apns)


async def phone(app, register=True):
    dev = await enrol(app, "ios")
    if register:
        st, out, _ = await call(app, "POST", "/api/v1/device/push-token", device=dev["credential"], body={"token": TOKEN, "environment": "development"})
        assert st == 200, out
    return dev


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


async def test_scan_sends_a_background_push_with_a_valid_jwt(app, apns):
    dev = await phone(app)
    st, out, _ = await call(app, "POST", f"/api/v1/devices/{dev['device_id']}/scan", body={}, token=human("boss"))
    assert st == 200 and out["result"] == "sent"
    url, headers, payload = apns.calls[0]
    assert url == f"https://api.sandbox.push.apple.com/3/device/{TOKEN}"
    assert headers["apns-push-type"] == "background" and headers["apns-priority"] == "5"
    assert headers["apns-topic"] == "uk.co.avltree9798.hachiman.companion"
    assert payload == {"aps": {"content-available": 1}, "hachiman": {"action": "scan", "request_id": payload["hachiman"]["request_id"]}}
    head, body, sig = headers["authorization"].removeprefix("bearer ").split(".")
    assert json.loads(b64d(head)) == {"alg": "ES256", "kid": "ABC123DEFG"} and json.loads(b64d(body))["iss"] == "W6RB25ZNB7"
    raw = b64d(sig)
    KEY.public_key().verify(encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")),
                            f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256()))
    st, d, _ = await call(app, "GET", f"/api/v1/devices/{dev['device_id']}", token=human("boss"))
    assert d["push"]["registered"] is True and d["push"]["last_result"] == "sent"
    assert TOKEN not in json.dumps(d)  # the token is never shown


async def test_rate_limited_and_requires_a_token(app, clock):
    dev = await phone(app)
    await call(app, "POST", f"/api/v1/devices/{dev['device_id']}/scan", body={}, token=human("boss"))
    st, err, _ = await call(app, "POST", f"/api/v1/devices/{dev['device_id']}/scan", body={}, token=human("boss"))
    assert st == 429
    clock.advance(seconds=61)
    st, _, _ = await call(app, "POST", f"/api/v1/devices/{dev['device_id']}/scan", body={}, token=human("boss"))
    assert st == 200
    other = await phone(app, register=False)
    st, err, _ = await call(app, "POST", f"/api/v1/devices/{other['device_id']}/scan", body={}, token=human("boss"))
    assert st == 409 and err["error"]["code"] == "no_push_token"


async def test_dead_token_is_cleared(app, apns):
    apns.status, apns.reason = 410, "Unregistered"
    dev = await phone(app)
    st, out, _ = await call(app, "POST", f"/api/v1/devices/{dev['device_id']}/scan", body={}, token=human("boss"))
    assert out["result"] == "failed:Unregistered"
    st, d, _ = await call(app, "GET", f"/api/v1/devices/{dev['device_id']}", token=human("boss"))
    assert d["push"]["registered"] is False


async def test_fleet_scan_and_validation(app, apns):
    await phone(app)
    await phone(app)
    mac = await enrol(app, "macos")
    st, out, _ = await call(app, "POST", "/api/v1/scans", body={}, token=human("boss"))
    assert out == {"sent": 2, "failed": 0, "skipped_recent": 0, "over_limit": False}
    st, err, _ = await call(app, "POST", "/api/v1/device/push-token", device=mac["credential"], body={"token": TOKEN, "environment": "development"})
    assert st == 409
    dev = await enrol(app, "ios")
    for bad in [{"token": "XYZ", "environment": "development"}, {"token": TOKEN, "environment": "staging"}, {"token": TOKEN}]:
        st, _, _ = await call(app, "POST", "/api/v1/device/push-token", device=dev["credential"], body=bad)
        assert st == 422


async def test_unconfigured_push_fails_closed(d1, clock):
    app = make_app(d1, clock)
    dev = await enrol(app, "ios")
    st, err, _ = await call(app, "POST", f"/api/v1/devices/{dev['device_id']}/scan", body={}, token=human("boss"))
    assert st == 503 and err["error"]["code"] == "push_not_configured"
