import hashlib

import pytest

from common import ApiError, FixedClock
from services.devices import DeviceService

ADMIN = "00000000-0000-4000-8000-000000000001"


@pytest.fixture
def clock():
    return FixedClock("2026-11-27T12:00:00.000000Z")


@pytest.fixture
async def svc(db, clock):
    await db.insert(
        "memberships",
        {"id": ADMIN, "oidc_subject": "admin@sub", "email": None, "role": "admin", "enabled": True, "created_at": clock.now()},
    )
    return DeviceService(db, clock)


async def test_enrolment_token_is_high_entropy_single_use_and_hashed(svc, db, d1):
    tok = await svc.create_enrolment_token(creator_id=ADMIN, label="mac-1", request_id="r1")
    assert tok["token"].startswith("hme_") and len(tok["token"]) >= 40
    rows = d1.conn.execute("SELECT token_hash FROM enrolment_tokens").fetchall()
    assert rows[0][0] == hashlib.sha256(tok["token"].encode()).hexdigest()
    assert tok["token"] not in str([tuple(r) for r in d1.conn.execute("SELECT * FROM enrolment_tokens")])
    assert tok["expires_at"] == "2026-11-27T12:10:00.000000Z"

    enrolled = await svc.enrol(tok["token"], platform="macos", os_version="26.1", agent_version="1.0.0", request_id="r2")
    assert enrolled["credential"].startswith("hmd_")
    assert enrolled["device_id"]
    with pytest.raises(ApiError) as e:  # replay
        await svc.enrol(tok["token"], platform="macos", os_version="26.1", agent_version="1.0.0", request_id="r3")
    assert e.value.status == 401
    assert d1.conn.execute("SELECT count(*) FROM devices").fetchone()[0] == 1


async def test_expired_or_unknown_enrolment_token_rejected(svc, clock):
    tok = await svc.create_enrolment_token(creator_id=ADMIN, label=None, request_id="r")
    clock.advance(seconds=601)
    for bad in [tok["token"], "hme_nope", "", "x" * 5000]:
        with pytest.raises(ApiError) as e:
            await svc.enrol(bad, platform="macos", os_version="26.1", agent_version="1.0.0", request_id="r")
        assert e.value.status == 401


async def test_device_credential_authentication_rotation_and_revocation(svc, clock):
    tok = await svc.create_enrolment_token(creator_id=ADMIN, label=None, request_id="r")
    enrolled = await svc.enrol(tok["token"], platform="ios", os_version="26.0", agent_version="1.0.0", request_id="r")
    cred = enrolled["credential"]
    device = await svc.authenticate_device(cred)
    assert device["id"] == enrolled["device_id"] and device["platform"] == "ios"

    rotated = await svc.rotate_credential(device["id"], cred, request_id="r")
    new = rotated["credential"]
    assert new != cred
    assert (await svc.authenticate_device(new))["id"] == device["id"]
    # bounded overlap: old credential still works briefly, then expires
    assert (await svc.authenticate_device(cred))["id"] == device["id"]
    clock.advance(seconds=3601)
    with pytest.raises(ApiError):
        await svc.authenticate_device(cred)
    assert (await svc.authenticate_device(new))["id"] == device["id"]

    await svc.revoke_device(device["id"], actor_id=ADMIN, request_id="r")
    with pytest.raises(ApiError) as e:
        await svc.authenticate_device(new)
    assert e.value.status == 401


async def test_credential_expires_after_90_days(svc, clock):
    tok = await svc.create_enrolment_token(creator_id=ADMIN, label=None, request_id="r")
    cred = (await svc.enrol(tok["token"], platform="macos", os_version="26.1", agent_version="1.0.0", request_id="r"))["credential"]
    clock.advance(seconds=90 * 86400 + 1)
    with pytest.raises(ApiError):
        await svc.authenticate_device(cred)


@pytest.mark.parametrize("bad", ["", "Bearer", "hmd_short", "hme_" + "a" * 43, "hmd_" + "!" * 43, None])
async def test_malformed_credentials_rejected_without_db_work(svc, db, bad):
    before = db.query_count
    with pytest.raises(ApiError) as e:
        await svc.authenticate_device(bad)
    assert e.value.status == 401
    assert db.query_count == before


async def test_enrol_validates_inputs(svc):
    tok = await svc.create_enrolment_token(creator_id=ADMIN, label=None, request_id="r")
    with pytest.raises(ApiError) as e:
        await svc.enrol(tok["token"], platform="windows", os_version="11", agent_version="1.0.0", request_id="r")
    assert e.value.status == 422


async def test_audit_entries_never_contain_tokens(svc, d1):
    tok = await svc.create_enrolment_token(creator_id=ADMIN, label=None, request_id="r")
    enrolled = await svc.enrol(tok["token"], platform="macos", os_version="26.1", agent_version="1.0.0", request_id="r")
    dump = str([tuple(r) for r in d1.conn.execute("SELECT * FROM audit_log")])
    assert tok["token"] not in dump and enrolled["credential"] not in dump
    actions = {r[0] for r in d1.conn.execute("SELECT action FROM audit_log")}
    assert {"enrolment_token.create", "device.enrol"} <= actions


async def test_concurrent_replay_of_one_token_creates_exactly_one_device(svc, d1):
    import asyncio

    tok = await svc.create_enrolment_token(creator_id=ADMIN, label=None, request_id="r")
    results = await asyncio.gather(
        *[svc.enrol(tok["token"], platform="macos", os_version="26.1", agent_version="1.0.0", request_id="r") for _ in range(3)],
        return_exceptions=True,
    )
    ok = [r for r in results if isinstance(r, dict)]
    failed = [r for r in results if isinstance(r, ApiError)]
    assert len(ok) == 1 and len(failed) == 2 and all(f.status == 401 for f in failed)
    assert d1.conn.execute("SELECT count(*) FROM devices").fetchone()[0] == 1
    assert d1.conn.execute("SELECT count(*) FROM device_credentials").fetchone()[0] == 1


async def test_batch_guard_blocks_replay_even_when_pre_read_is_stale(svc, d1):
    """Simulates the race window: the pre-read sees an unconsumed token, but the
    consumption guard in the atomic batch must still reject the second device."""
    tok = await svc.create_enrolment_token(creator_id=ADMIN, label=None, request_id="r")
    await svc.enrol(tok["token"], platform="macos", os_version="26.1", agent_version="1.0.0", request_id="r")
    d1.conn.execute("UPDATE enrolment_tokens SET consumed_at = NULL")  # stale read view
    with pytest.raises(ApiError) as e:
        await svc.enrol(tok["token"], platform="macos", os_version="26.1", agent_version="1.0.0", request_id="r")
    assert e.value.status == 401
    assert d1.conn.execute("SELECT count(*) FROM devices").fetchone()[0] == 1
    assert d1.conn.execute("SELECT count(*) FROM device_credentials").fetchone()[0] == 1
