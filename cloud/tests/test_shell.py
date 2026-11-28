"""Live shell: policy + local opt-in + step-up gated, signed input, recorded."""

import base64
import json
import time

import pytest

from test_api import call, human
from test_auth import AUD, ISS, sign
from test_commands import PUB, app, clock, enrol, open_envelope  # noqa: F401


def stale_human(sub, minutes_ago=30):
    t = int(time.time()) - minutes_ago * 60
    return sign({"iss": ISS, "aud": [AUD], "sub": sub, "iat": t, "nbf": t - 1, "exp": int(time.time()) + 300})


async def allow_shell(app):
    st, _, _ = await call(app, "PUT", "/api/v1/group-policies/default", token=human("boss"),
                          body={"settings": {"disabled_rules": [], "severity_overrides": {}, "allow_live_shell": True, "blocked_domains": [], "blocked_ips": [], "auto_response": {}}, "expected_version": 0})
    assert st == 200


async def open_session(app, dev, token=None):
    return await call(app, "POST", f"/api/v1/devices/{dev['device_id']}/shell-sessions", body={"reason": "IR-42 triage"}, token=token or human("boss"))


async def started(app):
    """An open session whose shell_open command the device has polled and started."""
    dev = await enrol(app)
    await allow_shell(app)
    st, s, _ = await open_session(app, dev)
    assert st == 201, s
    st, polled, _ = await call(app, "GET", "/api/v1/device/commands", device=dev["credential"])
    cmd = open_envelope(polled["items"][0])
    assert cmd["action"] == "shell_open" and cmd["params"]["session_id"] == s["id"]
    return dev, s


async def test_policy_must_allow_the_shell(app):
    dev = await enrol(app)
    st, out, _ = await open_session(app, dev)
    assert st == 403 and out["error"]["code"] == "shell_not_allowed_by_policy"


async def test_step_up_reauthentication_required(app):
    dev = await enrol(app)
    await allow_shell(app)
    st, out, _ = await open_session(app, dev, token=stale_human("boss"))
    assert st == 401 and out["error"]["code"] == "reauthentication_required"


async def test_only_admins_and_one_session_per_device(app):
    dev = await enrol(app)
    await allow_shell(app)
    await call(app, "POST", "/api/v1/memberships", body={"oidc_subject": "ana", "role": "analyst"}, token=human("boss"))
    st, _, _ = await open_session(app, dev, token=human("ana"))
    assert st == 403
    st, _, _ = await open_session(app, dev)
    assert st == 201
    st, out, _ = await open_session(app, dev)
    assert st == 409 and out["error"]["code"] == "session_exists"


async def test_signed_input_flows_to_device_and_output_back(app):
    dev, s = await started(app)
    sid = s["id"]
    for data in (b"id\n", b"exit\n"):
        st, out, _ = await call(app, "POST", f"/api/v1/shell-sessions/{sid}/input", token=human("boss"),
                                body={"kind": "data", "data": base64.b64encode(data).decode()})
        assert st == 200, out
    st, out, _ = await call(app, "GET", f"/api/v1/device/shell/{sid}/input?after=0", device=dev["credential"])
    assert st == 200 and len(out["items"]) == 2 and out["closed"] is False
    payloads = [open_envelope(e) for e in out["items"]]
    assert [p["seq"] for p in payloads] == [1, 2] and payloads[0]["type"] == "hachiman.shell.input"
    assert payloads[0]["session_id"] == sid and payloads[0]["device_id"] == dev["device_id"]
    assert base64.b64decode(payloads[0]["data"]) == b"id\n"
    # Output, strictly sequenced and idempotent on retry.
    for seq, chunk in ((1, b"uid=0(root)\n"), (1, b"uid=0(root)\n"), (2, b"$ ")):
        st, _, _ = await call(app, "POST", f"/api/v1/device/shell/{sid}/output", device=dev["credential"],
                              body={"seq": seq, "data": base64.b64encode(chunk).decode()})
        assert st == 200
    st, _, _ = await call(app, "POST", f"/api/v1/device/shell/{sid}/output", device=dev["credential"], body={"seq": 5, "data": ""})
    assert st == 409  # gaps are refused
    st, out, _ = await call(app, "GET", f"/api/v1/shell-sessions/{sid}/output?after=0", token=human("boss"))
    assert [base64.b64decode(c["data"]) for c in out["items"]] == [b"uid=0(root)\n", b"$ "] and out["status"] == "active"


async def test_close_ends_both_sides_and_transcript_is_kept(app):
    dev, s = await started(app)
    sid = s["id"]
    await call(app, "POST", f"/api/v1/shell-sessions/{sid}/input", token=human("boss"), body={"kind": "data", "data": base64.b64encode(b"ls\n").decode()})
    await call(app, "POST", f"/api/v1/device/shell/{sid}/output", device=dev["credential"], body={"seq": 1, "data": base64.b64encode(b"a b\n").decode()})
    st, out, _ = await call(app, "POST", f"/api/v1/shell-sessions/{sid}/close", body={}, token=human("boss"))
    assert st == 200 and out["status"] == "closed"
    st, out, _ = await call(app, "GET", f"/api/v1/device/shell/{sid}/input?after=1", device=dev["credential"])
    assert out["closed"] is True
    st, _, _ = await call(app, "POST", f"/api/v1/shell-sessions/{sid}/input", token=human("boss"), body={"kind": "data", "data": "eA=="})
    assert st == 409
    st, t, _ = await call(app, "GET", f"/api/v1/shell-sessions/{sid}/transcript", token=human("boss"))
    assert [(c["direction"], base64.b64decode(c["data"])) for c in t["items"]] == [("in", b"ls\n"), ("out", b"a b\n")]
    st, audit, _ = await call(app, "GET", "/api/v1/audit", token=human("boss"))
    actions = {r["action"] for r in audit["items"]}
    assert {"shell.open", "shell.close"} <= actions


async def test_device_reports_eof_and_refusal(app):
    dev, s = await started(app)
    st, out, _ = await call(app, "POST", f"/api/v1/device/shell/{s['id']}/output", device=dev["credential"],
                            body={"seq": 1, "data": "", "eof": True, "exit_code": 0})
    assert st == 200
    st, got, _ = await call(app, "GET", f"/api/v1/shell-sessions/{s['id']}", token=human("boss"))
    assert got["status"] == "closed" and got["close_reason"] == "shell_exited"


async def test_input_validation(app):
    dev, s = await started(app)
    sid = s["id"]
    for body in [{"kind": "data", "data": base64.b64encode(b"x" * 5000).decode()}, {"kind": "data", "data": "!!"},
                 {"kind": "exec"}, {"kind": "resize", "cols": 0, "rows": 24}, {"kind": "resize", "cols": 80, "rows": 9999}]:
        st, _, _ = await call(app, "POST", f"/api/v1/shell-sessions/{sid}/input", token=human("boss"), body=body)
        assert st == 422, body
    st, _, _ = await call(app, "POST", f"/api/v1/shell-sessions/{sid}/input", token=human("boss"), body={"kind": "resize", "cols": 120, "rows": 40})
    assert st == 200


async def test_other_devices_cannot_touch_the_session(app):
    dev, s = await started(app)
    other = await enrol(app)
    st, _, _ = await call(app, "GET", f"/api/v1/device/shell/{s['id']}/input?after=0", device=other["credential"])
    assert st == 404
    st, _, _ = await call(app, "POST", f"/api/v1/device/shell/{s['id']}/output", device=other["credential"], body={"seq": 1, "data": ""})
    assert st == 404


async def test_sessions_expire(app, clock):
    dev, s = await started(app)
    clock.advance(minutes=31)
    st, out, _ = await call(app, "GET", f"/api/v1/device/shell/{s['id']}/input?after=0", device=dev["credential"])
    assert out["closed"] is True
    st, got, _ = await call(app, "GET", f"/api/v1/shell-sessions/{s['id']}", token=human("boss"))
    assert got["status"] == "closed" and got["close_reason"] == "expired"


async def test_unknown_sessions_still_cost_the_device_budget(d1, clock):
    from test_commands import make_app

    app = make_app(d1, clock)
    app.config.admission_per_hour = 2
    dev = await enrol(app)
    bogus = "6f1c102b-0000-4000-8000-0000000000ff"
    for _ in range(2):
        st, _, _ = await call(app, "GET", f"/api/v1/device/shell/{bogus}/input?after=0", device=dev["credential"])
        assert st == 404
    st, _, _ = await call(app, "GET", f"/api/v1/device/shell/{bogus}/input?after=0", device=dev["credential"])
    assert st == 429
