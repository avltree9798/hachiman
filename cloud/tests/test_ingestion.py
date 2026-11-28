import copy
import json
import uuid

import pytest

from common import ApiError, FixedClock, sha256_hex
from services.devices import DeviceService
from services.ingestion import IngestionService, canonical_digest, derive_status

ADMIN = "00000000-0000-4000-8000-000000000001"


@pytest.fixture
def clock():
    return FixedClock("2026-11-27T12:00:00.000000Z")


async def enrol(db, clock, platform="macos"):
    svc = DeviceService(db, clock)
    if await db.table("memberships").where("id", ADMIN).first() is None:
        await db.insert("memberships", {"id": ADMIN, "oidc_subject": "a", "role": "admin", "enabled": True, "created_at": clock.now()})
    tok = await svc.create_enrolment_token(creator_id=ADMIN, label=None, request_id="r")
    out = await svc.enrol(tok["token"], platform=platform, os_version="26.1", agent_version="1.0.0", request_id="r")
    return await svc.authenticate_device(out["credential"])


def alert(**kw):
    a = {
        "alert_id": str(uuid.uuid4()),
        "rule_id": "EXEC-003",
        "rule_version": 1,
        "severity": "high",
        "confidence": "high",
        "first_seen_at": "2026-11-27T11:59:00.000000Z",
        "last_seen_at": "2026-11-27T11:59:00.000000Z",
        "count": 1,
        "summary": "Executable matches a curated malicious code identity",
        "evidence": {"exec_event_id": "e1", "process": {"executable_basename": "tool"}},
        "ioc": "sha256:" + "ab" * 32,
        "source_revision": 1,
    }
    a.update(kw)
    return a


def item(a, message_id=None):
    return {"message_id": message_id or str(uuid.uuid4()), "payload_digest": canonical_digest(a), "alert": a}


@pytest.fixture
async def setup(db, clock):
    device = await enrol(db, clock)
    return IngestionService(db, clock, max_batch=8), device


async def test_accepts_new_alert_and_sets_server_creation_time(setup, d1):
    svc, device = setup
    a = alert()
    res = await svc.ingest_alerts(device, {"schema_version": 1, "items": [item(a)]}, request_id="r")
    assert res["items"][0]["status"] == "accepted"
    row = d1.conn.execute("SELECT * FROM alerts").fetchone()
    assert row["cloud_created_at"] == "2026-11-27T12:00:00.000000Z" and row["cloud_created_day"] == "2026-11-27"
    assert row["platform"] == "macos" and row["status"] == "open" and row["count"] == 1


async def test_duplicate_same_digest_acknowledged_and_conflicting_digest_rejected(setup, d1):
    svc, device = setup
    a = alert()
    it = item(a)
    await svc.ingest_alerts(device, {"schema_version": 1, "items": [it]}, request_id="r")
    again = await svc.ingest_alerts(device, {"schema_version": 1, "items": [it]}, request_id="r")
    assert again["items"][0]["status"] == "duplicate"
    evil = item(alert(alert_id=a["alert_id"], count=99), message_id=it["message_id"])
    res = await svc.ingest_alerts(device, {"schema_version": 1, "items": [evil]}, request_id="r")
    assert res["items"][0]["status"] == "rejected" and res["items"][0]["code"] == "conflict"
    assert d1.conn.execute("SELECT count FROM alerts").fetchone()[0] == 1
    assert d1.conn.execute("SELECT count(*) FROM audit_log WHERE action='ingest.digest_conflict'").fetchone()[0] == 1


async def test_cumulative_revisions_are_monotonic_and_preserve_disposition(setup, d1):
    svc, device = setup
    a1 = alert()
    await svc.ingest_alerts(device, {"schema_version": 1, "items": [item(a1)]}, request_id="r")
    d1.conn.execute("UPDATE alerts SET status='false_positive', status_reason='analyst', version=2")
    a3 = dict(a1, count=5, source_revision=3, last_seen_at="2026-11-27T11:59:30.000000Z")
    a2 = dict(a1, count=3, source_revision=2)
    await svc.ingest_alerts(device, {"schema_version": 1, "items": [item(a3)]}, request_id="r")
    await svc.ingest_alerts(device, {"schema_version": 1, "items": [item(a2)]}, request_id="r")  # late, older
    row = d1.conn.execute("SELECT * FROM alerts").fetchone()
    assert row["count"] == 5 and row["source_revision"] == 3
    assert row["status"] == "false_positive" and row["status_reason"] == "analyst" and row["version"] == 2
    assert row["cloud_created_at"] == "2026-11-27T12:00:00.000000Z"
    # immutable reported fields cannot be changed by later revisions
    a4 = dict(a1, severity="low", rule_id="DEV-002", source_revision=4)
    await svc.ingest_alerts(device, {"schema_version": 1, "items": [item(a4)]}, request_id="r")
    row = d1.conn.execute("SELECT * FROM alerts").fetchone()
    assert row["reported_severity"] == "high" and row["rule_id"] == "EXEC-003"


async def test_cannot_touch_another_devices_alert(setup, db, clock, d1):
    svc, device = setup
    other = await enrol(db, clock)
    a = alert()
    await svc.ingest_alerts(device, {"schema_version": 1, "items": [item(a)]}, request_id="r")
    hijack = dict(a, count=50, source_revision=9)
    res = await svc.ingest_alerts(other, {"schema_version": 1, "items": [item(hijack)]}, request_id="r")
    assert res["items"][0]["status"] == "rejected" and res["items"][0]["code"] == "forbidden"
    row = d1.conn.execute("SELECT * FROM alerts").fetchone()
    assert row["device_id"] == device["id"] and row["count"] == 1


@pytest.mark.parametrize(
    "mutate,code",
    [
        (lambda a: a.update(severity="severe"), "schema_error"),
        (lambda a: a.update(count=0), "schema_error"),
        (lambda a: a.update(count=True), "schema_error"),
        (lambda a: a.update(summary="x" * 513), "schema_error"),
        (lambda a: a.update(evidence={"blob": "x" * 9000}), "schema_error"),
        (lambda a: a.update(alert_id="not-a-uuid"), "schema_error"),
        (lambda a: a.update(rule_id="drop table"), "schema_error"),
        (lambda a: a.update(ioc="md5:abc"), "schema_error"),
        (lambda a: a.update(first_seen_at="yesterday"), "schema_error"),
        (lambda a: a.update(last_seen_at="2026-11-27T11:00:00.000000Z"), "schema_error"),  # before first_seen
        (lambda a: a.update(unexpected=1), "schema_error"),
        (lambda a: a.update(source_revision=0), "schema_error"),
    ],
)
async def test_item_schema_errors_are_isolated_per_item(setup, mutate, code):
    svc, device = setup
    bad = alert()
    mutate(bad)
    good = alert()
    res = await svc.ingest_alerts(device, {"schema_version": 1, "items": [item(bad), item(good)]}, request_id="r")
    assert res["items"][0]["status"] == "rejected" and res["items"][0]["code"] == code
    assert res["items"][0]["retryable"] is False
    assert res["items"][1]["status"] == "accepted"


async def test_payload_digest_must_match_canonical_alert(setup):
    svc, device = setup
    it = item(alert())
    it["payload_digest"] = "0" * 64
    res = await svc.ingest_alerts(device, {"schema_version": 1, "items": [it]}, request_id="r")
    assert res["items"][0]["code"] == "digest_mismatch"


@pytest.mark.parametrize(
    "body,status",
    [
        ({"schema_version": 2, "items": []}, 422),
        ({"schema_version": 1}, 422),
        ({"schema_version": 1, "items": "x"}, 422),
        ({"schema_version": 1, "items": [{}] * 9}, 413),
        ([], 422),
    ],
)
async def test_batch_level_rejections(setup, body, status):
    svc, device = setup
    with pytest.raises(ApiError) as e:
        await svc.ingest_alerts(device, body, request_id="r")
    assert e.value.status == status


async def test_duplicate_message_ids_within_one_batch_rejected(setup):
    svc, device = setup
    it = item(alert())
    with pytest.raises(ApiError) as e:
        await svc.ingest_alerts(device, {"schema_version": 1, "items": [it, it]}, request_id="r")
    assert e.value.status == 422


async def test_d1_budget_per_free_batch(setup, d1):
    svc, device = setup
    d1.reset_counters()
    await svc.ingest_alerts(device, {"schema_version": 1, "items": [item(alert()) for _ in range(8)]}, request_id="r")
    assert d1.invocations <= 40, d1.invocations  # Free target ≤40 counted operations (REQ-CLD-016)


async def test_ingest_into_completed_day_marks_it_dirty(setup, d1, clock):
    svc, device = setup
    d1.conn.execute("INSERT INTO overview_day_state (day, generation, completed_at, dirty) VALUES ('2026-11-27', 1, 'x', 0)")
    await svc.ingest_alerts(device, {"schema_version": 1, "items": [item(alert())]}, request_id="r")
    assert tuple(d1.conn.execute("SELECT dirty, generation FROM overview_day_state").fetchone()) == (1, 2)


# ---------------------------------------------------------------- heartbeat


def hb(**kw):
    body = {
        "schema_version": 1,
        "platform": "macos",
        "agent_version": "1.0.0",
        "os_version": "26.1",
        "protection_status": "protected",
        "reason_codes": [],
        "permission": {"fda_state": "granted", "verified_at": "2026-11-27T11:59:50.000000Z", "remaining_validity_seconds": 290},
        "sensor_session": str(uuid.uuid4()),
        "connectivity": "online",
        "counters": {"queue_depth": 0, "outbox_depth": 0, "events_lost": 0, "db_bytes": 1024},
        "coverage": {"process.exec": "active", "security.tcc": "active"},
        "last_observation_at": "2026-11-27T11:59:59.000000Z",
        "policy_version": "1:3",
    }
    body.update(kw)
    return body


async def test_heartbeat_uses_server_receipt_time_and_caps_fda_validity(setup, d1, clock):
    svc, device = setup
    await svc.heartbeat(device, hb(permission={"fda_state": "granted", "verified_at": "2030-01-01T00:00:00.000000Z", "remaining_validity_seconds": 86400}), request_id="r")
    row = d1.conn.execute("SELECT * FROM devices").fetchone()
    assert row["last_seen_at"] == "2026-11-27T12:00:00.000000Z"
    assert row["fda_valid_until"] == "2026-11-27T12:05:00.000000Z"  # capped at 300 s from receipt


async def test_heartbeat_platform_must_match_enrolled_device(setup):
    svc, device = setup
    with pytest.raises(ApiError) as e:
        await svc.heartbeat(device, hb(platform="ios"), request_id="r")
    assert e.value.status == 422


def test_derive_status_expires_fda_and_liveness():
    base = {
        "platform": "macos",
        "last_seen_at": "2026-11-27T12:00:00.000000Z",
        "fda_valid_until": "2026-11-27T12:05:00.000000Z",
        "protection_status": "protected",
        "status": "active",
    }
    s = derive_status(base, now="2026-11-27T12:04:59.000000Z")
    assert s["current_protection"] == "protected" and s["liveness"] == "live"
    s = derive_status(base, now="2026-11-27T12:05:01.000000Z")
    assert s["current_protection"] == "unknown" and s["reason"] == "permission_verification_expired"
    assert s["last_reported_protection"] == "protected"
    s = derive_status(base, now="2026-11-27T12:32:01.000000Z")
    assert s["liveness"] == "stale" and s["current_protection"] == "unknown"
    ios = dict(base, platform="ios", fda_valid_until=None)
    assert derive_status(ios, now="2026-11-27T12:20:00.000000Z")["current_protection"] == "protected"
    assert derive_status(dict(base, fda_valid_until=None), now="2026-11-27T12:00:01.000000Z")["current_protection"] == "unknown"
    assert derive_status(dict(base, last_seen_at=None), now="2026-11-27T12:00:01.000000Z")["liveness"] == "never"
    assert derive_status(dict(base, status="revoked"), now="2026-11-27T12:00:01.000000Z")["current_protection"] == "unknown"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b.update(protection_status="invincible"),
        lambda b: b.update(reason_codes=["x"] * 17),
        lambda b: b.update(counters={"queue_depth": -1}),
        lambda b: b.update(counters={"x" * 65: 1}),
        lambda b: b.update(coverage={"k": "v" * 33}),
        lambda b: b.update(permission={"fda_state": "granted", "verified_at": "bad", "remaining_validity_seconds": 1}),
        lambda b: b.update(extra=True),
    ],
)
async def test_heartbeat_schema_validation(setup, mutate):
    svc, device = setup
    body = hb()
    mutate(body)
    with pytest.raises(ApiError) as e:
        await svc.heartbeat(device, body, request_id="r")
    assert e.value.status == 422


def test_canonical_digest_is_sorted_compact_utf8():
    a = {"b": 1, "a": "é"}
    assert canonical_digest(a) == sha256_hex(json.dumps(a, sort_keys=True, separators=(",", ":"), ensure_ascii=False))


async def test_ios_mtd_heartbeat_shape_is_accepted(db, clock, d1):
    """Mirrors FleetReport.heartbeat in HachimanMobileThreat (Swift)."""
    device = await enrol(db, clock, platform="ios")
    svc = IngestionService(db, clock)
    body = {
        "schema_version": 1, "platform": "ios", "agent_version": "1.0.0", "os_version": "26.1",
        "protection_status": "degraded", "reason_codes": ["network.tls_interception", "device.no_passcode"],
        "connectivity": "online", "counters": {},
        "coverage": {"web.safari": "on", "sms.filter": "user_configured", "network.tls": "on", "network.wifi": "off", "device.integrity": "on"},
        "posture": {"risk_level": "critical", "findings": 2, "network.tls_interception": "critical", "device.no_passcode": "high"},
        "last_observation_at": "2026-11-27T11:59:00.000000Z",
    }
    out = await svc.heartbeat(device, body, request_id="r")
    assert out["fda_valid_until"] is None  # FDA never applies to iOS
    row = d1.conn.execute("SELECT protection_status, posture_json FROM devices WHERE id = ?", (device["id"],)).fetchone()
    assert row[0] == "degraded" and '"risk_level":"critical"' in row[1]


def test_live_unprotected_report_is_shown_without_permission_evidence():
    # Missing/expired FDA evidence only blocks positive claims. A live Mac that
    # says it is unprotected is believed, with its own reason (no sensor yet).
    base = {
        "platform": "macos", "status": "active", "last_seen_at": "2026-11-27T12:00:00.000000Z",
        "fda_valid_until": None, "protection_status": "unprotected", "protection_reason": "no_health_evidence",
    }
    s = derive_status(base, now="2026-11-27T12:00:05.000000Z")
    assert s["current_protection"] == "unprotected" and s["reason"] == "no_health_evidence"
    # Positive claims still need fresh evidence.
    for claimed in ("protected", "degraded"):
        s = derive_status(dict(base, protection_status=claimed), now="2026-11-27T12:00:05.000000Z")
        assert s["current_protection"] == "unknown" and s["reason"] == "permission_verification_expired"
    # An unrecognised claim is never echoed.
    assert derive_status(dict(base, protection_status="bogus"), now="2026-11-27T12:00:05.000000Z")["current_protection"] == "unknown"
