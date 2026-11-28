"""Console-side tamper signals: an agent that goes silent, and a local unenrolment."""

import datetime

from common import fmt
from services.tamper import SILENCE, SilentAgentSweep
from test_api import call, human
from test_commands import app, clock, enrol  # noqa: F401


async def test_silent_agent_raises_one_alert_per_silence(app, clock, db):
    dev = await enrol(app)
    await call(app, "POST", "/api/v1/device/heartbeat", device=dev["credential"], body={
        "schema_version": 1, "platform": "macos", "agent_version": "1.0.0", "os_version": "26.1", "protection_status": "unprotected",
        "reason_codes": [], "counters": {}, "coverage": {}})
    sweep = SilentAgentSweep(db, clock)
    assert (await sweep.run())["raised"] == 0  # just reported
    clock.advance(seconds=SILENCE.total_seconds() + 60)
    assert (await sweep.run())["raised"] == 1
    assert (await sweep.run())["raised"] == 0  # idempotent for the same silence
    st, out, _ = await call(app, "GET", "/api/v1/alerts", token=human("boss"))
    a = next(x for x in out["items"] if x["rule_id"] == "TAMPER-002")
    assert a["device_id"] == dev["device_id"] and a["reported_severity"] == "medium" and a["status"] == "open"


async def test_revoked_devices_are_not_reported_silent(app, clock, db):
    dev = await enrol(app)
    await call(app, "POST", f"/api/v1/devices/{dev['device_id']}/revoke", body={}, token=human("boss"))
    clock.advance(hours=5)
    assert (await SilentAgentSweep(db, clock).run())["raised"] == 0


async def test_local_unenrol_revokes_and_is_audited(app):
    dev = await enrol(app)
    st, out, _ = await call(app, "POST", "/api/v1/device/unenrol", body={"reason": "local_admin"}, device=dev["credential"])
    assert st == 200
    st, _, _ = await call(app, "GET", "/api/v1/device/commands", device=dev["credential"])
    assert st == 401  # credential no longer works
    st, d, _ = await call(app, "GET", f"/api/v1/devices/{dev['device_id']}", token=human("boss"))
    assert d["status"] == "revoked"
    st, audit, _ = await call(app, "GET", "/api/v1/audit", token=human("boss"))
    assert any(r["action"] == "device.self_unenrol" for r in audit["items"])
