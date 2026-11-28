import uuid

import pytest

from common import ApiError, FixedClock
from services.admin import AdminService
from services.retention import RetentionService


@pytest.fixture
def clock():
    return FixedClock("2026-11-27T12:00:00.000000Z")


def add_device(d1, status="active", created="2026-11-27T10:00:00.000000Z"):
    did = str(uuid.uuid4())
    d1.conn.execute(
        "INSERT INTO devices (id, label, platform, status, created_at, last_seen_at, protection_status, fda_valid_until) VALUES (?, 'mac', 'macos', ?, ?, ?, 'protected', ?)",
        (did, status, created, "2026-11-27T11:59:00.000000Z", "2026-11-27T12:03:00.000000Z"),
    )
    return did


def add_alert(d1, device, day):
    aid = str(uuid.uuid4())
    ts = f"{day}T09:00:00.000000Z"
    d1.conn.execute(
        """INSERT INTO alerts (id, device_id, platform, rule_id, rule_version, reported_severity, confidence,
        first_seen_at, last_seen_at, count, status, version, summary, evidence_json, source_revision,
        cloud_created_at, cloud_created_day, updated_at)
        VALUES (?, ?, 'macos', 'EXEC-003', 1, 'high', 'high', ?, ?, 1, 'open', 1, 's', '{}', 1, ?, ?, ?)""",
        (aid, device, ts, ts, ts, day, ts),
    )
    return aid


async def test_bootstrap_admin_only_for_configured_subject(db, d1, clock):
    svc = AdminService(db, clock, bootstrap_subject="boss@idp")
    m = await svc.resolve_membership({"sub": "boss@idp", "email": "boss@example.com"}, request_id="r")
    assert m["role"] == "admin"
    again = await svc.resolve_membership({"sub": "boss@idp"}, request_id="r")
    assert again["id"] == m["id"]
    with pytest.raises(ApiError) as e:
        await svc.resolve_membership({"sub": "stranger"}, request_id="r")
    assert e.value.status == 403  # no open signup
    assert d1.conn.execute("SELECT count(*) FROM memberships").fetchone()[0] == 1


async def test_disabled_membership_forbidden_and_roles_managed(db, d1, clock):
    svc = AdminService(db, clock, bootstrap_subject="boss")
    admin = await svc.resolve_membership({"sub": "boss"}, request_id="r")
    viewer = await svc.create_membership({"oidc_subject": "v@idp", "role": "viewer"}, actor_id=admin["id"], request_id="r")
    assert (await svc.resolve_membership({"sub": "v@idp"}, request_id="r"))["role"] == "viewer"
    await svc.update_membership(viewer["id"], {"enabled": False}, actor_id=admin["id"], request_id="r")
    with pytest.raises(ApiError) as e:
        await svc.resolve_membership({"sub": "v@idp"}, request_id="r")
    assert e.value.status == 403
    with pytest.raises(ApiError):
        await svc.create_membership({"oidc_subject": "v@idp", "role": "viewer"}, actor_id=admin["id"], request_id="r")  # duplicate
    with pytest.raises(ApiError):
        await svc.create_membership({"oidc_subject": "x", "role": "root"}, actor_id=admin["id"], request_id="r")
    with pytest.raises(ApiError) as e:  # cannot lock out the last admin
        await svc.update_membership(admin["id"], {"role": "viewer"}, actor_id=admin["id"], request_id="r")
    assert e.value.status == 409


async def test_device_list_detail_with_derived_status(db, d1, clock):
    a = add_device(d1)
    add_device(d1, status="revoked", created="2026-11-27T09:00:00.000000Z")
    svc = AdminService(db, clock, bootstrap_subject=None)
    page = await svc.list_devices({"status": "active"})
    assert [d["id"] for d in page["items"]] == [a]
    assert page["items"][0]["current_protection"] == "protected"
    clock.advance(seconds=200)  # past fda_valid_until
    detail = await svc.get_device(a)
    assert detail["current_protection"] == "unknown" and detail["last_reported_protection"] == "protected"
    with pytest.raises(ApiError):
        await svc.get_device("not-a-uuid")


async def test_audit_list_paginated(db, d1, clock):
    svc = AdminService(db, clock, bootstrap_subject="boss")
    await svc.resolve_membership({"sub": "boss"}, request_id="r")
    page = await svc.list_audit({"limit": "10"})
    assert page["items"][0]["action"] == "membership.bootstrap_admin"


async def test_retention_deletes_whole_expired_days_and_cascades(db, d1, clock):
    dev = add_device(d1)
    old = add_alert(d1, dev, "2026-10-28")  # day 30 back: expired (keep today + 29)
    keep = add_alert(d1, dev, "2026-10-29")
    d1.conn.execute("INSERT INTO alert_notes (id, alert_id, author_id, text, created_at) SELECT ?, ?, id, 'n', 'x' FROM memberships LIMIT 0", (str(uuid.uuid4()), old))
    d1.conn.execute("INSERT INTO overview_daily VALUES ('2026-10-28', 'macos', 'high', 1, 1)")
    d1.conn.execute("INSERT INTO overview_day_state VALUES ('2026-10-28', 1, 'x', 0)")
    d1.conn.execute("INSERT INTO ingest_receipts VALUES (?, ?, ?, NULL, '2026-11-19T00:00:00.000000Z')", (dev, str(uuid.uuid4()), "0" * 64))
    d1.conn.execute("INSERT INTO ingest_receipts VALUES (?, ?, ?, NULL, '2026-11-21T00:00:00.000000Z')", (dev, str(uuid.uuid4()), "0" * 64))
    d1.conn.execute("INSERT INTO audit_log VALUES (?, 'human', 'a', 'x', NULL, 'success', 'r', NULL, '2026-08-28T00:00:00.000000Z')", (str(uuid.uuid4()),))
    stats = await RetentionService(db, clock).run(batch=90)
    ids = {r[0] for r in d1.conn.execute("SELECT id FROM alerts")}
    assert ids == {keep}
    assert d1.conn.execute("SELECT count(*) FROM overview_daily").fetchone()[0] == 0
    assert d1.conn.execute("SELECT count(*) FROM overview_day_state").fetchone()[0] == 0
    assert d1.conn.execute("SELECT count(*) FROM ingest_receipts").fetchone()[0] == 1
    assert d1.conn.execute("SELECT count(*) FROM audit_log WHERE created_at < '2026-08-29'").fetchone()[0] == 0
    assert stats["alerts"] == 1


async def test_retention_is_bounded_per_run(db, d1, clock):
    dev = add_device(d1)
    for _ in range(5):
        add_alert(d1, dev, "2026-10-01")
    svc = RetentionService(db, clock)
    assert (await svc.run(batch=2))["alerts"] == 2
    assert d1.conn.execute("SELECT count(*) FROM alerts").fetchone()[0] == 3


async def test_bootstrap_by_verified_email_only(db, d1, clock):
    svc = AdminService(db, clock, bootstrap_subject=None, bootstrap_email="Boss@Example.com", email_trusted=True)
    m = await svc.resolve_membership({"sub": "3f2c9a7e-uuid-from-access", "email": "boss@example.com"}, request_id="r")
    assert m["role"] == "admin" and m["oidc_subject"] == "3f2c9a7e-uuid-from-access"
    # Bound to the subject from then on: a later token with the same email but another subject is not admin.
    with pytest.raises(ApiError) as e:
        await svc.resolve_membership({"sub": "other-subject", "email": "boss@example.com"}, request_id="r")
    assert e.value.status == 403
    assert d1.conn.execute("SELECT count(*) FROM memberships").fetchone()[0] == 1


async def test_bootstrap_email_requires_verified_email(db, d1, clock):
    svc = AdminService(db, clock, bootstrap_subject=None, bootstrap_email="boss@example.com", email_trusted=False)
    with pytest.raises(ApiError):
        await svc.resolve_membership({"sub": "s1", "email": "boss@example.com"}, request_id="r")  # unverified OIDC email
    with pytest.raises(ApiError):
        await svc.resolve_membership({"sub": "s1", "email": "boss@example.com", "email_verified": "true"}, request_id="r")  # string, not bool
    m = await svc.resolve_membership({"sub": "s1", "email": "boss@example.com", "email_verified": True}, request_id="r")
    assert m["role"] == "admin"


async def test_device_detail_includes_recent_alerts_and_posture(db, d1, clock):
    did = add_device(d1)
    d1.conn.execute("UPDATE devices SET posture_json = ?, coverage_json = ? WHERE id = ?",
                    ('{"risk_level":"high","device.no_passcode":"high"}', '{"coverage":{"web.safari":"on"},"counters":{"events_lost":0}}', did))
    for day in ["2026-11-25", "2026-11-26", "2026-11-27"]:
        add_alert(d1, did, day)
    other = add_device(d1)
    add_alert(d1, other, "2026-11-27")
    detail = await AdminService(db, clock, bootstrap_subject=None).get_device(did)
    assert detail["posture"]["risk_level"] == "high"
    assert detail["coverage"]["coverage"]["web.safari"] == "on"
    assert [a["cloud_created_day"] for a in detail["recent_alerts"]] == ["2026-11-27", "2026-11-26", "2026-11-25"]
    assert all(a["device_id"] == did for a in detail["recent_alerts"])
    assert "evidence_json" not in detail["recent_alerts"][0]
