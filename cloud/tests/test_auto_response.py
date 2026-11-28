"""Policy-driven automatic containment: a new alert for a configured rule makes the
console issue a signed contain_executable command, once, audited as automation."""

import uuid

from services.ingestion import canonical_digest
from test_api import call, human
from test_commands import app, clock, enrol, open_envelope  # noqa: F401

SHA = "ab" * 32


def settings(auto):
    return {"disabled_rules": [], "severity_overrides": {}, "allow_live_shell": False, "blocked_domains": [], "blocked_ips": [], "auto_response": auto}


async def set_policy(app, auto, version=0):
    st, out, _ = await call(app, "PUT", "/api/v1/group-policies/default", body={"settings": settings(auto), "expected_version": version}, token=human("boss"))
    assert st == 200, out


async def upload(app, dev, rule="PERS-001", sha=SHA, revision=1, alert_id=None):
    alert = {"alert_id": alert_id or str(uuid.uuid4()), "rule_id": rule, "rule_version": 1, "severity": "high", "confidence": "high",
             "first_seen_at": "2026-11-28T11:00:00.000000Z", "last_seen_at": "2026-11-28T11:00:00.000000Z", "count": revision,
             "summary": "x", "evidence": {}, "source_revision": revision}
    if sha:
        alert["target_sha256"] = sha
    item = {"message_id": str(uuid.uuid4()), "payload_digest": canonical_digest(alert), "alert": alert}
    st, out, _ = await call(app, "POST", "/api/v1/device/alerts/batch", body={"schema_version": 1, "items": [item]}, device=dev["credential"])
    assert st == 200 and out["items"][0]["status"] == "accepted", out
    return alert["alert_id"]


async def polled(app, dev):
    st, out, _ = await call(app, "GET", "/api/v1/device/commands", device=dev["credential"])
    return [open_envelope(e) for e in out["items"]]


async def test_configured_rule_is_contained_automatically_once(app):
    dev = await enrol(app)
    await set_policy(app, {"PERS-001": "contain_and_quarantine"})
    aid = await upload(app, dev)
    cmds = await polled(app, dev)
    assert [(c["action"], c["params"]) for c in cmds] == [("contain_executable", {"sha256": SHA, "quarantine": True})]
    assert cmds[0]["issuer"] == "automation"
    await upload(app, dev, revision=2, alert_id=aid)  # a later revision of the same alert: no second command
    assert await polled(app, dev) == []
    st, audit, _ = await call(app, "GET", "/api/v1/audit", token=human("boss"))
    assert any(r["action"] == "action.auto_issue" for r in audit["items"])


async def test_no_automation_without_policy_hash_or_on_other_rules(app):
    dev = await enrol(app)
    await upload(app, dev)  # no policy
    await set_policy(app, {"EXEC-003": "contain"})
    await upload(app, dev)  # other rule
    await upload(app, dev, rule="EXEC-003", sha=None)  # no hash to act on
    assert await polled(app, dev) == []
    await upload(app, dev, rule="EXEC-003")
    assert [c["params"] for c in await polled(app, dev)] == [{"sha256": SHA, "quarantine": False}]


async def test_policy_validation(app):
    for bad in [{"NOPE-1": "contain"}, {"PERS-001": "delete_everything"}, {"PERS-001": True}, ["PERS-001"]]:
        st, _, _ = await call(app, "PUT", "/api/v1/group-policies/default", body={"settings": settings(bad), "expected_version": 0}, token=human("boss"))
        assert st == 422, bad


async def test_target_hash_is_validated_and_shown(app):
    dev = await enrol(app)
    alert = {"alert_id": str(uuid.uuid4()), "rule_id": "PERS-001", "rule_version": 1, "severity": "high", "confidence": "high",
             "first_seen_at": "2026-11-28T11:00:00.000000Z", "last_seen_at": "2026-11-28T11:00:00.000000Z", "count": 1, "summary": "x",
             "evidence": {}, "source_revision": 1, "target_sha256": "XYZ"}
    item = {"message_id": str(uuid.uuid4()), "payload_digest": canonical_digest(alert), "alert": alert}
    st, out, _ = await call(app, "POST", "/api/v1/device/alerts/batch", body={"schema_version": 1, "items": [item]}, device=dev["credential"])
    assert out["items"][0]["status"] == "rejected"
    aid = await upload(app, dev)
    st, got, _ = await call(app, "GET", f"/api/v1/alerts/{aid}", token=human("boss"))
    assert got["target_sha256"] == SHA


async def test_ios_alerts_are_never_auto_contained(app):
    dev = await enrol(app, "ios")
    await set_policy(app, {"PERS-001": "contain"})
    await upload(app, dev)
    st, out, _ = await call(app, "GET", f"/api/v1/devices/{dev['device_id']}/actions", token=human("boss"))
    assert out["items"] == []
