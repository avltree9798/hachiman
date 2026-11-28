import uuid

import pytest

from common import ApiError, FixedClock
from services.alerts import AlertService, decode_cursor, encode_cursor
from services.overview import OverviewService

ADMIN = "00000000-0000-4000-8000-000000000001"
DEV = "00000000-0000-4000-8000-0000000000d1"


@pytest.fixture
def clock():
    return FixedClock("2026-11-27T12:00:00.000000Z")


@pytest.fixture
async def seeded(db, d1, clock):
    d1.conn.execute(
        "INSERT INTO memberships (id, oidc_subject, role, enabled, created_at) VALUES (?, 's', 'admin', 1, 'x')", (ADMIN,)
    )
    d1.conn.execute(
        "INSERT INTO devices (id, platform, status, created_at, last_seen_at) VALUES (?, 'macos', 'active', 'x', ?)",
        (DEV, clock.now()),
    )
    return db


def add_alert(d1, created, *, status="open", severity="high", platform="macos", aid=None):
    aid = aid or str(uuid.uuid4())
    d1.conn.execute(
        """INSERT INTO alerts (id, device_id, platform, rule_id, rule_version, reported_severity, confidence,
        first_seen_at, last_seen_at, count, status, version, summary, evidence_json, source_revision,
        cloud_created_at, cloud_created_day, updated_at)
        VALUES (?, ?, ?, 'EXEC-003', 1, ?, 'high', ?, ?, 1, ?, 1, 's', '{}', 1, ?, ?, ?)""",
        (aid, DEV, platform, severity, created, created, status, created, created[:10], created),
    )
    return aid


async def test_list_alerts_paginates_with_stable_cursor_and_filters(seeded, d1, clock):
    ids = [add_alert(d1, f"2026-11-27T10:00:{i:02d}.000000Z") for i in range(5)]
    add_alert(d1, "2026-11-27T10:00:02.000000Z", status="resolved")
    svc = AlertService(seeded, clock)
    page1 = await svc.list_alerts({"status": "open", "limit": "2"})
    assert [a["id"] for a in page1["items"]] == [ids[4], ids[3]]
    page2 = await svc.list_alerts({"status": "open", "limit": "2", "cursor": page1["next_cursor"]})
    assert [a["id"] for a in page2["items"]] == [ids[2], ids[1]]
    page3 = await svc.list_alerts({"status": "open", "limit": "2", "cursor": page2["next_cursor"]})
    assert [a["id"] for a in page3["items"]] == [ids[0]] and page3["next_cursor"] is None


@pytest.mark.parametrize(
    "params",
    [
        {"limit": "101"},
        {"limit": "0"},
        {"limit": "abc"},
        {"status": "deleted"},
        {"severity": "x"},
        {"platform": "windows"},
        {"device_id": "not-uuid"},
        {"cursor": "garbage"},
        {"sort": "summary"},  # no arbitrary sorting
        {"since": "yesterday"},
    ],
)
async def test_list_alerts_rejects_bad_params(seeded, clock, params):
    with pytest.raises(ApiError) as e:
        await AlertService(seeded, clock).list_alerts(params)
    assert e.value.status in (400, 422)


def test_cursor_roundtrip_and_tamper_rejection():
    c = encode_cursor("2026-11-27T10:00:00.000000Z", "00000000-0000-4000-8000-000000000001")
    assert decode_cursor(c) == ("2026-11-27T10:00:00.000000Z", "00000000-0000-4000-8000-000000000001")
    for bad in ["", "e30", c + "x", "W10", "WyJhIiwiYiJd"]:
        with pytest.raises(ApiError):
            decode_cursor(bad)


async def test_disposition_requires_expected_version_and_valid_transition(seeded, d1, clock):
    aid = add_alert(d1, "2026-11-27T10:00:00.000000Z")
    svc = AlertService(seeded, clock)
    out = await svc.update_disposition(aid, {"status": "acknowledged", "reason": "looking", "expected_version": 1}, actor_id=ADMIN, request_id="r")
    assert out["version"] == 2 and out["status"] == "acknowledged"
    with pytest.raises(ApiError) as e:  # stale version
        await svc.update_disposition(aid, {"status": "resolved", "reason": "x", "expected_version": 1}, actor_id=ADMIN, request_id="r")
    assert e.value.status == 409
    with pytest.raises(ApiError) as e:  # invalid transition: acknowledged -> acknowledged
        await svc.update_disposition(aid, {"status": "acknowledged", "reason": "x", "expected_version": 2}, actor_id=ADMIN, request_id="r")
    assert e.value.status == 409
    await svc.update_disposition(aid, {"status": "resolved", "reason": "fixed", "expected_version": 2}, actor_id=ADMIN, request_id="r")
    with pytest.raises(ApiError) as e:  # reopen needs a reason
        await svc.update_disposition(aid, {"status": "open", "reason": "", "expected_version": 3}, actor_id=ADMIN, request_id="r")
    assert e.value.status == 422
    with pytest.raises(ApiError) as e:
        await svc.update_disposition(str(uuid.uuid4()), {"status": "resolved", "reason": "x", "expected_version": 1}, actor_id=ADMIN, request_id="r")
    assert e.value.status == 404
    assert d1.conn.execute("SELECT count(*) FROM audit_log WHERE action='alert.disposition'").fetchone()[0] == 2


async def test_notes_bounded_and_returned_with_detail(seeded, d1, clock):
    aid = add_alert(d1, "2026-11-27T10:00:00.000000Z")
    svc = AlertService(seeded, clock)
    await svc.add_note(aid, {"text": "<script>alert(1)</script>"}, author_id=ADMIN, request_id="r")
    with pytest.raises(ApiError):
        await svc.add_note(aid, {"text": "x" * 2049}, author_id=ADMIN, request_id="r")
    with pytest.raises(ApiError):
        await svc.add_note(aid, {"text": ""}, author_id=ADMIN, request_id="r")
    detail = await svc.get_alert(aid)
    assert detail["notes"][0]["text"] == "<script>alert(1)</script>"  # stored verbatim; UI escapes
    assert detail["evidence"] == {} and detail["evidence_scope"] == "redacted_excerpt_full_evidence_remains_local"


async def test_overview_live_counts_bounded_with_lower_bound_label(seeded, d1, clock):
    for i in range(5):
        add_alert(d1, f"2026-11-27T09:00:0{i}.000000Z", severity="high")
    add_alert(d1, "2026-11-27T09:00:09.000000Z", severity="low", platform="ios", status="resolved")
    svc = OverviewService(seeded, clock, today_cap=4, unresolved_cap=3)
    ov = await svc.overview()
    assert ov["today"]["exact"] is False and ov["today"]["count"] == 4 and ov["today"]["label"] == "4+"
    assert ov["unresolved"]["exact"] is False and ov["unresolved"]["label"] == "3+"
    svc2 = OverviewService(seeded, clock)
    ov2 = await svc2.overview()
    assert ov2["today"]["exact"] is True and ov2["today"]["count"] == 6
    assert ov2["today"]["by_severity"] == {"high": 5, "low": 1}
    assert ov2["unresolved"] == {"count": 5, "exact": True, "label": "5"}
    assert ov2["devices"]["live"] == 1


async def test_rollup_materialises_closed_days_and_respects_dirty_generation(seeded, d1, clock):
    add_alert(d1, "2026-11-25T09:00:00.000000Z", severity="high")
    add_alert(d1, "2026-11-25T10:00:00.000000Z", severity="high", platform="ios")
    add_alert(d1, "2026-11-26T09:00:00.000000Z", severity="low")
    add_alert(d1, "2026-11-27T09:00:00.000000Z")  # today: never materialised
    svc = OverviewService(seeded, clock)
    done = await svc.rollup_closed_days(max_days=30)
    assert "2026-11-27" not in done and {"2026-11-25", "2026-11-26"} <= set(done)
    rows = {tuple(r) for r in d1.conn.execute("SELECT day, platform, reported_severity, alert_count FROM overview_daily")}
    assert ("2026-11-25", "macos", "high", 1) in rows and ("2026-11-25", "ios", "high", 1) in rows
    assert ("2026-11-26", "macos", "low", 1) in rows
    # Idempotent re-run.
    assert await svc.rollup_closed_days(max_days=30) == []
    # A deletion marks the day dirty; overview labels it pending until recomputed.
    d1.conn.execute("DELETE FROM alerts WHERE cloud_created_day='2026-11-25' AND platform='ios'")
    await svc.mark_day_dirty("2026-11-25")
    ov = await svc.overview()
    day = next(d for d in ov["history"] if d["day"] == "2026-11-25")
    assert day["state"] == "pending"
    await svc.rollup_closed_days(max_days=30)
    rows = {tuple(r) for r in d1.conn.execute("SELECT day, platform, reported_severity, alert_count FROM overview_daily")}
    assert ("2026-11-25", "ios", "high", 1) not in rows
    ov = await svc.overview()
    assert next(d for d in ov["history"] if d["day"] == "2026-11-25")["state"] == "complete"
    assert len(ov["history"]) == 29


async def test_rollup_cas_does_not_publish_stale_totals_as_complete(seeded, d1, clock, monkeypatch):
    add_alert(d1, "2026-11-25T09:00:00.000000Z")
    svc = OverviewService(seeded, clock)
    original = svc._count_day

    async def racing(day):
        result = await original(day)
        await svc.mark_day_dirty(day)  # concurrent deletion/late insert during computation
        return result

    monkeypatch.setattr(svc, "_count_day", racing)
    await svc.rollup_closed_days(max_days=30)
    state = d1.conn.execute("SELECT dirty FROM overview_day_state WHERE day='2026-11-25'").fetchone()
    assert state[0] == 1  # still dirty → shown as pending, recomputed next run


async def test_overview_read_budget(seeded, d1, clock):
    for i in range(20):
        add_alert(d1, f"2026-11-27T09:00:{i:02d}.000000Z")
    svc = OverviewService(seeded, clock)
    d1.reset_counters()
    await svc.overview()
    assert d1.invocations <= 6
    assert d1.rows_read <= 1000  # hard target incl. history (REQ-CAP-008)
