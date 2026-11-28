"""Fleet hunting: one query fanned out as signed hunt commands, results aggregated."""

from test_api import call, human
from test_commands import app, clock, enrol, open_envelope  # noqa: F401


async def run_hunt(app, body):
    return await call(app, "POST", "/api/v1/hunts", body=body, token=human("boss"))


async def test_hunt_fans_out_to_active_macs_and_aggregates(app):
    macs = [await enrol(app) for _ in range(2)]
    ios = await enrol(app, "ios")
    st, h, _ = await run_hunt(app, {"type": "bundle_id", "value": "com.evil.app"})
    assert st == 201 and h["targeted"] == 2 and h["skipped_unsupported"] == 1
    for i, d in enumerate(macs):
        st, out, _ = await call(app, "GET", "/api/v1/device/commands", device=d["credential"])
        cmd = open_envelope(out["items"][0])
        assert cmd["action"] == "hunt" and cmd["params"] == {"type": "bundle_id", "value": "com.evil.app"}
        matches = [{"where": "application", "path": "/Applications/Evil.app"}] if i == 0 else []
        await call(app, "POST", f"/api/v1/device/commands/{cmd['command_id']}/result", device=d["credential"],
                   body={"status": "succeeded", "output": {"matches": matches, "truncated": False}})
    st, got, _ = await call(app, "GET", f"/api/v1/hunts/{h['id']}", token=human("boss"))
    assert st == 200 and got["summary"] == {"devices": 2, "completed": 2, "with_matches": 1}
    hit = next(r for r in got["devices"] if r["device_id"] == macs[0]["device_id"])
    assert hit["matches"] == [{"where": "application", "path": "/Applications/Evil.app"}]
    st, lst, _ = await call(app, "GET", "/api/v1/hunts", token=human("boss"))
    assert lst["items"][0]["id"] == h["id"] and lst["items"][0]["value"] == "com.evil.app"


async def test_hunt_can_target_one_group(app):
    st, g, _ = await call(app, "POST", "/api/v1/groups", body={"name": "Finance"}, token=human("boss"))
    a, b = await enrol(app), await enrol(app)
    await call(app, "PUT", f"/api/v1/devices/{a['device_id']}/group", body={"group_id": g["id"]}, token=human("boss"))
    st, h, _ = await run_hunt(app, {"type": "sha256", "value": "ab" * 32, "group_id": g["id"]})
    assert st == 201 and h["targeted"] == 1


async def test_hunt_validation_and_roles(app):
    await enrol(app)
    for body in [{"type": "shell", "value": "id"}, {"type": "sha256", "value": "x"}, {"type": "path", "value": "relative"}, {"type": "sha256"},
                 {"type": "bundle_id", "value": "a b"}]:
        st, _, _ = await run_hunt(app, body)
        assert st == 422, body
    await call(app, "POST", "/api/v1/memberships", body={"oidc_subject": "ana", "role": "analyst"}, token=human("boss"))
    st, _, _ = await call(app, "POST", "/api/v1/hunts", body={"type": "sha256", "value": "ab" * 32}, token=human("ana"))
    assert st == 403
    st, out, _ = await call(app, "GET", "/api/v1/hunts", token=human("ana"))
    assert st == 200  # analysts can read results


async def test_hunts_are_capped_per_request(app):
    app.config.profile = "free"
    for _ in range(3):
        await enrol(app)
    from services import hunts
    hunts.FREE_MAX_DEVICES = 2
    try:
        st, h, _ = await run_hunt(app, {"type": "sha256", "value": "ab" * 32})
        assert st == 201 and h["targeted"] == 2 and h["skipped_over_limit"] == 1
    finally:
        hunts.FREE_MAX_DEVICES = 40


async def test_hunt_is_audited(app):
    await enrol(app)
    await run_hunt(app, {"type": "persistence_label", "value": "com.evil.updater"})
    st, out, _ = await call(app, "GET", "/api/v1/audit", token=human("boss"))
    assert any(r["action"] == "hunt.create" for r in out["items"])
