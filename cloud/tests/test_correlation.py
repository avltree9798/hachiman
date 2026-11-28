import uuid
from pathlib import Path

import pytest

from common import ApiError, FixedClock
from correlation.fleet import FleetCorrelator, load_fleet_rules
from services.incidents import IncidentService

ROOT = Path(__file__).resolve().parents[2]
IOC = "sha256:" + "ab" * 32


@pytest.fixture
def clock():
    return FixedClock("2026-11-28T12:00:00.000000Z")


def add_device(d1):
    did = str(uuid.uuid4())
    d1.conn.execute("INSERT INTO devices (id, platform, status, created_at) VALUES (?, 'macos', 'active', 'x')", (did,))
    return did


def add_alert(d1, device, created, *, ioc=IOC, confidence="high", platform="macos"):
    aid = str(uuid.uuid4())
    d1.conn.execute(
        """INSERT INTO alerts (id, device_id, platform, rule_id, rule_version, reported_severity, confidence,
        first_seen_at, last_seen_at, count, status, version, summary, evidence_json, ioc, source_revision,
        cloud_created_at, cloud_created_day, updated_at)
        VALUES (?, ?, ?, 'EXEC-003', 1, 'high', ?, ?, ?, 1, 'open', 1, 's', '{}', ?, 1, ?, ?, ?)""",
        (aid, device, platform, confidence, created, created, ioc, created, created[:10], created),
    )
    return aid


def test_vendored_evaluator_is_byte_identical():
    a = (ROOT / "rules/compiler/hachiman_rules/evaluator.py").read_bytes()
    b = (ROOT / "cloud/src/correlation/evaluator.py").read_bytes()
    assert a == b, "run scripts/vendor_rules.py"


def test_fleet_rules_artifact_up_to_date():
    import sys

    sys.path.insert(0, str(ROOT / "rules" / "compiler"))
    from hachiman_rules.compiler import canonical_json, compile_rule_source

    from correlation.fleet_rules_data import CANONICAL_JSON

    expected = canonical_json({"rules": [compile_rule_source(p.read_bytes()) for p in sorted((ROOT / "rules/fleet").glob("*.yaml"))]})
    assert CANONICAL_JSON.encode("utf-8") == expected


async def test_two_devices_same_ioc_within_window_yield_one_incident(db, d1, clock):
    d_a, d_b = add_device(d1), add_device(d1)
    a1 = add_alert(d1, d_a, "2026-11-28T08:00:00.000000Z")
    a2 = add_alert(d1, d_b, "2026-11-28T09:00:00.000000Z")
    corr = FleetCorrelator(db, clock, load_fleet_rules())
    stats = await corr.run(max_alerts=200)
    assert stats["incidents_touched"] >= 1
    rows = d1.conn.execute("SELECT * FROM incidents").fetchall()
    assert len(rows) == 1
    members = {r[0] for r in d1.conn.execute("SELECT alert_id FROM incident_alerts")}
    assert members == {a1, a2}
    inc = rows[0]
    assert inc["correlation_rule_id"] == "FLEET-001" and inc["first_seen_at"] == "2026-11-28T08:00:00.000000Z"
    assert "not proof" in inc["explanation"].lower()


async def test_replay_and_reruns_are_idempotent(db, d1, clock):
    d_a, d_b = add_device(d1), add_device(d1)
    add_alert(d1, d_a, "2026-11-28T08:00:00.000000Z")
    add_alert(d1, d_b, "2026-11-28T09:00:00.000000Z")
    corr = FleetCorrelator(db, clock, load_fleet_rules())
    await corr.run(max_alerts=200)
    d1.conn.execute("DELETE FROM job_cursors")  # full replay from the start
    await corr.run(max_alerts=200)
    await corr.run(max_alerts=200)
    assert d1.conn.execute("SELECT count(*) FROM incidents").fetchone()[0] == 1
    assert d1.conn.execute("SELECT count(*) FROM incident_alerts").fetchone()[0] == 2


@pytest.mark.parametrize(
    "second",
    [
        {"same_device": True},
        {"created": "2026-11-29T08:00:01.000000Z"},  # > 24 h later
        {"confidence": "medium"},
        {"ioc": "sha256:" + "cd" * 32},
        {"ioc": None},
    ],
)
async def test_non_correlating_inputs(db, d1, clock, second):
    clock.set("2026-11-30T00:00:00.000000Z")
    d_a = add_device(d1)
    d_b = d_a if second.get("same_device") else add_device(d1)
    add_alert(d1, d_a, "2026-11-28T08:00:00.000000Z")
    add_alert(
        d1, d_b, second.get("created", "2026-11-28T09:00:00.000000Z"),
        ioc=second.get("ioc", IOC), confidence=second.get("confidence", "high"),
    )
    await FleetCorrelator(db, clock, load_fleet_rules()).run(max_alerts=200)
    assert d1.conn.execute("SELECT count(*) FROM incidents").fetchone()[0] == 0


async def test_delayed_third_device_joins_existing_incident(db, d1, clock):
    devs = [add_device(d1) for _ in range(3)]
    add_alert(d1, devs[0], "2026-11-28T08:00:00.000000Z")
    add_alert(d1, devs[1], "2026-11-28T09:00:00.000000Z")
    corr = FleetCorrelator(db, clock, load_fleet_rules())
    await corr.run(max_alerts=200)
    add_alert(d1, devs[2], "2026-11-28T10:00:00.000000Z")
    await corr.run(max_alerts=200)
    assert d1.conn.execute("SELECT count(*) FROM incidents").fetchone()[0] == 1
    assert d1.conn.execute("SELECT count(*) FROM incident_alerts").fetchone()[0] == 3


async def test_work_is_bounded_and_cursor_resumes(db, d1, clock):
    d_a, d_b = add_device(d1), add_device(d1)
    for i in range(5):
        add_alert(d1, d_a if i % 2 else d_b, f"2026-11-28T08:00:0{i}.000000Z", ioc="sha256:" + f"{i:02d}" * 32)
    corr = FleetCorrelator(db, clock, load_fleet_rules())
    s1 = await corr.run(max_alerts=2)
    s2 = await corr.run(max_alerts=2)
    s3 = await corr.run(max_alerts=2)
    s4 = await corr.run(max_alerts=2)
    assert [s["processed"] for s in (s1, s2, s3, s4)] == [2, 2, 1, 0]


async def test_incident_status_patch_with_version_and_audit(db, d1, clock):
    d_a, d_b = add_device(d1), add_device(d1)
    add_alert(d1, d_a, "2026-11-28T08:00:00.000000Z")
    add_alert(d1, d_b, "2026-11-28T09:00:00.000000Z")
    await FleetCorrelator(db, clock, load_fleet_rules()).run(max_alerts=200)
    svc = IncidentService(db, clock)
    page = await svc.list_incidents({})
    inc_id = page["items"][0]["id"]
    detail = await svc.get_incident(inc_id)
    assert len(detail["alert_ids"]) == 2
    out = await svc.update_status(inc_id, {"status": "acknowledged", "reason": "triage", "expected_version": 1}, actor_id="a", request_id="r")
    assert out["version"] == 2
    with pytest.raises(ApiError) as e:
        await svc.update_status(inc_id, {"status": "resolved", "reason": "x", "expected_version": 1}, actor_id="a", request_id="r")
    assert e.value.status == 409
