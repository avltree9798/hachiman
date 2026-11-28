"""Mac agent self-update: registering releases, rolling out, automatic updates."""

from services.agent_updates import AgentUpdateService, release_url_ok
from test_api import call, human
from test_commands import app, clock, enrol, open_envelope  # noqa: F401

SHA = "ab" * 32


def release(v="1.1.0", **over):
    return {"version": v, "url": f"https://github.com/avltree9798/hachiman/releases/download/agent-v{v}/hachiman-agent-{v}.tar.gz",
            "sha256": SHA, "size": 12_345_678, **over}


async def set_version(db, dev, version):
    await db.table("devices").where("id", dev["device_id"]).update({"agent_version": version})


async def test_register_deploy_and_device_receives_a_signed_update(app, db):
    st, r, _ = await call(app, "POST", "/api/v1/agent-releases", body=release(), token=human("boss"))
    assert st == 201
    st, _, _ = await call(app, "POST", "/api/v1/agent-releases", body=release(), token=human("boss"))
    assert st == 409
    mac, done = await enrol(app), await enrol(app)
    await set_version(db, done, "1.1.0")  # already current: skipped
    phone = await enrol(app, "ios")  # noqa: F841 (never targeted)
    st, out, _ = await call(app, "POST", "/api/v1/agent-releases/1.1.0/deploy", body={}, token=human("boss"))
    assert out == {"issued": 1, "up_to_date": 1, "over_limit": False}
    st, polled, _ = await call(app, "GET", "/api/v1/device/commands", device=mac["credential"])
    cmd = open_envelope(polled["items"][0])
    assert cmd["action"] == "update_agent" and cmd["params"] == release()
    st, ov, _ = await call(app, "GET", "/api/v1/agent-releases", token=human("boss"))
    assert ov["releases"][0]["version"] == "1.1.0" and ov["fleet_versions"] == {"1.0.0": 1, "1.1.0": 1}


async def test_admins_cant_hand_craft_update_commands(app):
    mac = await enrol(app)
    st, err, _ = await call(app, "POST", f"/api/v1/devices/{mac['device_id']}/actions",
                            body={"action": "update_agent", "params": release(url="https://evil.example/x.tar.gz")}, token=human("boss"))
    assert st == 422


async def test_release_validation():
    assert release_url_ok(release()["url"], "1.1.0")
    for bad in ["https://evil.example/a/b/releases/download/t/hachiman-agent-1.1.0.tar.gz",
                "https://github.com/a/b/releases/download/t/hachiman-agent-1.2.0.tar.gz",
                "https://github.com/a/../releases/download/t/hachiman-agent-1.1.0.tar.gz",
                "http://github.com/a/b/releases/download/t/hachiman-agent-1.1.0.tar.gz"]:
        assert not release_url_ok(bad, "1.1.0"), bad


async def test_bad_releases_are_refused(app):
    for bad in [release(version="1.1"), release(sha256="xyz"), release(size=0), release(url="https://github.com/a/b/x.tar.gz")]:
        st, _, _ = await call(app, "POST", "/api/v1/agent-releases", body=bad, token=human("boss"))
        assert st == 422, bad


async def test_automatic_updates_are_bounded_and_retried(app, clock, db):
    await call(app, "POST", "/api/v1/agent-releases", body=release(), token=human("boss"))
    st, _, _ = await call(app, "PUT", "/api/v1/agent-updates/config", body={"auto_update": True, "target_version": None}, token=human("boss"))
    assert st == 422
    st, _, _ = await call(app, "PUT", "/api/v1/agent-updates/config", body={"auto_update": True, "target_version": "9.9.9"}, token=human("boss"))
    assert st == 404
    st, _, _ = await call(app, "PUT", "/api/v1/agent-updates/config", body={"auto_update": True, "target_version": "1.1.0"}, token=human("boss"))
    assert st == 200
    for _ in range(12):
        await enrol(app)
    svc = AgentUpdateService(db, clock, app.commands(type("C", (), {"db": db})()))
    assert (await svc.run())["issued"] == 10  # per-tick cap
    assert (await svc.run())["issued"] == 2
    assert (await svc.run())["issued"] == 0  # each Mac asked at most once per 6 hours
    clock.advance(hours=7)
    assert (await svc.run())["issued"] == 10
