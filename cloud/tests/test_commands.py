"""Signed response-action channel (console -> device)."""

import base64
import json
import uuid

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from api.app import App, Config
from auth.jwt import JwksCache, JwtVerifier
from common import FixedClock
from test_api import ORIGIN, call, human
from test_auth import AUD, ISS, KEY, FakeFetcher, jwk

SEED = bytes(range(32))
PUB = Ed25519PrivateKey.from_private_bytes(SEED).public_key()


@pytest.fixture
def clock():
    return FixedClock("2026-11-28T12:00:00.000000Z")


def make_app(d1, clock, **over):
    cfg = Config(
        deployment_id="deployment-acme", deployment_root_keys={}, app_origin=ORIGIN, bootstrap_admin_subject="boss",
        admission_per_hour=1000, action_key_id="act-1", action_signing_seed=SEED, **over,
    )
    verifier = JwtVerifier(issuer=ISS, audience=AUD, jwks=JwksCache("u", FakeFetcher([jwk(KEY, "k1")])))
    return App(cfg, binding=d1, clock=clock, verifier=verifier)


@pytest.fixture
def app(d1, clock):
    return make_app(d1, clock)


async def enrol(app, platform="macos"):
    st, tok, _ = await call(app, "POST", "/api/v1/enrolment-tokens", body={}, token=human("boss"))
    st, out, _ = await call(app, "POST", "/api/v1/devices/enrol",
                            body={"token": tok["token"], "platform": platform, "os_version": "26.1", "agent_version": "1.0.0"})
    assert st == 201, out
    return out


async def issue(app, device_id, action="collect_diagnostics", params=None, token=None, **extra):
    body = {"action": action, "params": params or {}, **extra}
    return await call(app, "POST", f"/api/v1/devices/{device_id}/actions", body=body, token=token or human("boss"))


def open_envelope(env):
    payload = base64.b64decode(env["payload"])
    PUB.verify(base64.b64decode(env["signature"]), payload)  # raises if invalid
    return json.loads(payload)


async def test_issue_poll_verify_and_report_result(app, clock):
    dev = await enrol(app)
    st, cmd, _ = await issue(app, dev["device_id"], reason="triage")
    assert st == 201 and cmd["status"] == "pending" and cmd["action"] == "collect_diagnostics"
    st, out, _ = await call(app, "GET", "/api/v1/device/commands", device=dev["credential"])
    assert st == 200 and len(out["items"]) == 1
    env = out["items"][0]
    assert env["key_id"] == "act-1"
    p = open_envelope(env)
    assert p == {
        "v": 1, "type": "hachiman.command", "command_id": cmd["id"], "deployment_id": "deployment-acme",
        "device_id": dev["device_id"], "action": "collect_diagnostics", "params": {}, "reason": "triage",
        "issued_at": "2026-11-28T12:00:00.000000Z", "not_after": "2026-11-28T12:10:00.000000Z", "issuer": p["issuer"],
    }
    # Delivered once only.
    st, out, _ = await call(app, "GET", "/api/v1/device/commands", device=dev["credential"])
    assert out["items"] == []
    st, out, _ = await call(app, "POST", f"/api/v1/device/commands/{cmd['id']}/result",
                            body={"status": "succeeded", "detail": "ok", "output": {"events": 3}}, device=dev["credential"])
    assert st == 200
    st, got, _ = await call(app, "GET", f"/api/v1/actions/{cmd['id']}", token=human("boss"))
    assert got["status"] == "succeeded" and got["result"] == {"status": "succeeded", "detail": "ok", "output": {"events": 3}}
    # Idempotent repeat of the same result; a different one conflicts.
    st, _, _ = await call(app, "POST", f"/api/v1/device/commands/{cmd['id']}/result", body={"status": "succeeded", "detail": "ok", "output": {"events": 3}}, device=dev["credential"])
    assert st == 200
    st, _, _ = await call(app, "POST", f"/api/v1/device/commands/{cmd['id']}/result", body={"status": "failed"}, device=dev["credential"])
    assert st == 409


async def test_public_key_endpoint_matches_signer(app):
    dev = await enrol(app)
    st, out, _ = await call(app, "GET", "/api/v1/device/action-key", device=dev["credential"])
    raw = PUB.public_bytes_raw()
    assert st == 200 and out == {"key_id": "act-1", "public_key": base64.b64encode(raw).decode(), "deployment_id": "deployment-acme"}
    Ed25519PublicKey.from_public_bytes(base64.b64decode(out["public_key"]))


@pytest.mark.parametrize("action,params", [
    ("collect_diagnostics", {}), ("isolate", {}), ("release", {}), ("collect_processes", {}), ("collect_software", {}), ("collect_network", {}),
    ("kill_process", {"pid": 4242, "start_time": 1764331200000000}),
    ("quarantine_file", {"path": "/Users/a/Downloads/evil.dmg", "sha256": "ab" * 32}),
    ("contain_executable", {"sha256": "ab" * 32, "quarantine": True}),
])
async def test_valid_actions(app, action, params):
    dev = await enrol(app)
    st, cmd, _ = await issue(app, dev["device_id"], action, params)
    assert st == 201, cmd
    assert cmd["params"] == params


@pytest.mark.parametrize("action,params", [
    ("rm_rf", {}), ("collect_diagnostics", {"x": 1}), ("isolate", {"allow": ["evil.com"]}),
    ("kill_process", {"pid": 0, "start_time": 1}), ("kill_process", {"pid": 1, "start_time": 1}), ("kill_process", {"pid": "1", "start_time": 1}),
    ("kill_process", {"pid": 4242}), ("kill_process", {"pid": 4242, "start_time": -5}),
    ("quarantine_file", {"path": "relative/x", "sha256": "ab" * 32}), ("quarantine_file", {"path": "/a/../etc/passwd", "sha256": "ab" * 32}),
    ("quarantine_file", {"path": "/a\x00b", "sha256": "ab" * 32}), ("quarantine_file", {"path": "/a", "sha256": "AB" * 32}),
    ("quarantine_file", {"path": "/" + "a" * 1024, "sha256": "ab" * 32}), ("quarantine_file", {"path": "/System/Library/x", "sha256": "ab" * 32}),
    ("contain_executable", {"sha256": "ab" * 32}), ("contain_executable", {"sha256": "AB" * 32, "quarantine": True}),
    ("contain_executable", {"sha256": "ab" * 32, "quarantine": "yes"}),
])
async def test_invalid_actions_are_rejected(app, action, params):
    dev = await enrol(app)
    st, out, _ = await issue(app, dev["device_id"], action, params)
    assert st == 422, out


async def test_only_admins_issue_and_cancel(app):
    dev = await enrol(app)
    await call(app, "POST", "/api/v1/memberships", body={"oidc_subject": "ana", "role": "analyst"}, token=human("boss"))
    st, _, _ = await issue(app, dev["device_id"], token=human("ana"))
    assert st == 403
    st, cmd, _ = await issue(app, dev["device_id"])
    st, _, _ = await call(app, "POST", f"/api/v1/actions/{cmd['id']}/cancel", body={}, token=human("ana"))
    assert st == 403
    st, out, _ = await call(app, "GET", f"/api/v1/devices/{dev['device_id']}/actions", token=human("ana"))
    assert st == 200 and len(out["items"]) == 1  # analysts can see history


async def test_cancel_only_before_delivery(app):
    dev = await enrol(app)
    st, c1, _ = await issue(app, dev["device_id"])
    st, out, _ = await call(app, "POST", f"/api/v1/actions/{c1['id']}/cancel", body={}, token=human("boss"))
    assert st == 200 and out["status"] == "cancelled"
    st, out, _ = await call(app, "GET", "/api/v1/device/commands", device=dev["credential"])
    assert out["items"] == []  # never delivered
    st, c2, _ = await issue(app, dev["device_id"])
    await call(app, "GET", "/api/v1/device/commands", device=dev["credential"])
    st, out, _ = await call(app, "POST", f"/api/v1/actions/{c2['id']}/cancel", body={}, token=human("boss"))
    assert st == 409


async def test_expired_commands_are_not_delivered(app, clock):
    dev = await enrol(app)
    st, cmd, _ = await issue(app, dev["device_id"])
    clock.advance(minutes=11)
    st, out, _ = await call(app, "GET", "/api/v1/device/commands", device=dev["credential"])
    assert out["items"] == []
    st, got, _ = await call(app, "GET", f"/api/v1/actions/{cmd['id']}", token=human("boss"))
    assert got["status"] == "expired"


async def test_devices_cannot_see_or_answer_other_devices_commands(app):
    a, b = await enrol(app), await enrol(app)
    st, cmd, _ = await issue(app, a["device_id"])
    st, out, _ = await call(app, "GET", "/api/v1/device/commands", device=b["credential"])
    assert out["items"] == []
    await call(app, "GET", "/api/v1/device/commands", device=a["credential"])
    st, _, _ = await call(app, "POST", f"/api/v1/device/commands/{cmd['id']}/result", body={"status": "succeeded"}, device=b["credential"])
    assert st == 404


async def test_result_validation(app):
    dev = await enrol(app)
    st, cmd, _ = await issue(app, dev["device_id"])
    # Not yet delivered: a result is premature.
    st, _, _ = await call(app, "POST", f"/api/v1/device/commands/{cmd['id']}/result", body={"status": "succeeded"}, device=dev["credential"])
    assert st == 409
    await call(app, "GET", "/api/v1/device/commands", device=dev["credential"])
    for body in [{"status": "done"}, {"status": "failed", "detail": "x" * 513}, {"status": "failed", "output": "str"},
                 {"status": "failed", "output": {"x": "y" * 300000}}, {"status": "failed", "evil": 1}]:
        st, _, _ = await call(app, "POST", f"/api/v1/device/commands/{cmd['id']}/result", body=body, device=dev["credential"])
        assert st == 422, body


async def test_ios_revoked_and_unknown_devices_cannot_be_targeted(app):
    ios = await enrol(app, "ios")
    st, out, _ = await issue(app, ios["device_id"])
    assert st == 422 and out["error"]["code"] == "unsupported_platform"
    st, _, _ = await issue(app, str(uuid.uuid4()))
    assert st == 404
    mac = await enrol(app)
    await call(app, "POST", f"/api/v1/devices/{mac['device_id']}/revoke", body={}, token=human("boss"))
    st, _, _ = await issue(app, mac["device_id"])
    assert st == 409


async def test_group_fan_out_signs_one_command_per_device(app):
    st, g, _ = await call(app, "POST", "/api/v1/groups", body={"name": "Fleet"}, token=human("boss"))
    macs = [await enrol(app) for _ in range(3)]
    ios = await enrol(app, "ios")
    for d in macs + [ios]:
        await call(app, "PUT", f"/api/v1/devices/{d['device_id']}/group", body={"group_id": g["id"]}, token=human("boss"))
    st, out, _ = await call(app, "POST", f"/api/v1/groups/{g['id']}/actions", body={"action": "isolate", "params": {}}, token=human("boss"))
    assert st == 201 and out["issued"] == 3 and out["skipped_unsupported"] == 1
    for d in macs:
        st, polled, _ = await call(app, "GET", "/api/v1/device/commands", device=d["credential"])
        assert open_envelope(polled["items"][0])["device_id"] == d["device_id"]


async def test_actions_are_audited(app):
    dev = await enrol(app)
    st, cmd, _ = await issue(app, dev["device_id"], "isolate")
    await call(app, "GET", "/api/v1/device/commands", device=dev["credential"])
    await call(app, "POST", f"/api/v1/device/commands/{cmd['id']}/result", body={"status": "succeeded"}, device=dev["credential"])
    st, out, _ = await call(app, "GET", "/api/v1/audit", token=human("boss"))
    actions = [r["action"] for r in out["items"]]
    assert "action.issue" in actions and "action.result" in actions


async def test_channel_fails_closed_without_signing_key(d1, clock):
    app = make_app(d1, clock)
    app.config.action_signing_seed = None
    dev = await enrol(app)
    st, out, _ = await issue(app, dev["device_id"])
    assert st == 503 and out["error"]["code"] == "action_channel_not_configured"
    st, _, _ = await call(app, "GET", "/api/v1/device/action-key", device=dev["credential"])
    assert st == 503


async def test_process_list_results_fit_but_other_routes_keep_the_small_cap(app):
    from api.http import Request

    dev = await enrol(app)
    st, cmd, _ = await issue(app, dev["device_id"], "collect_processes")
    await call(app, "GET", "/api/v1/device/commands", device=dev["credential"])
    procs = [[i, 1, 501, 1764331200000000 + i, f"/Applications/App{i}.app/Contents/MacOS/App{i}", "ABCDE12345", f"com.example.app{i}", False] for i in range(1500)]
    st, out, _ = await call(app, "POST", f"/api/v1/device/commands/{cmd['id']}/result", device=dev["credential"],
                            body={"status": "succeeded", "output": {"processes": procs}})
    assert st == 200, out
    big = b'{"label":"' + b"x" * (200 * 1024) + b'"}'
    resp = await app.handle(Request("POST", "/api/v1/devices/enrol", "", {"content-type": "application/json"}, big))
    assert resp.status == 413


async def test_cleanup_actions_are_validated(app):
    dev = await enrol(app)
    ok_cases = [("collect_forensics", {}), ("kill_process_tree", {"pid": 4242, "start_time": 5}),
                ("remove_persistence", {"path": "/Users/bob/Library/LaunchAgents/com.evil.plist", "sha256": "ab" * 32}),
                ("remove_persistence", {"path": "/Library/LaunchDaemons/com.evil.plist", "sha256": "ab" * 32})]
    for action, params in ok_cases:
        st, out, _ = await issue(app, dev["device_id"], action=action, params=params)
        assert st == 201, (action, out)
    bad = [("remove_persistence", {"path": "/etc/evil.plist", "sha256": "ab" * 32}),
           ("remove_persistence", {"path": "/Library/LaunchDaemons/../x.plist", "sha256": "ab" * 32}),
           ("remove_persistence", {"path": "/Users/bob/Library/LaunchAgents/sub/x.plist", "sha256": "ab" * 32}),
           ("remove_persistence", {"path": "/Library/LaunchDaemons/x.plist", "sha256": "nope"}),
           ("kill_process_tree", {"pid": 1, "start_time": 5}), ("collect_forensics", {"x": 1})]
    for action, params in bad:
        st, _, _ = await issue(app, dev["device_id"], action=action, params=params)
        assert st == 422, (action, params)


async def test_scan_files_takes_no_parameters(app):
    dev = await enrol(app)
    assert (await issue(app, dev["device_id"], action="scan_files"))[0] == 201
    assert (await issue(app, dev["device_id"], action="scan_files", params={"path": "/"}))[0] == 422
