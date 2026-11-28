"""Mac agent self-update: registering releases, rolling out, automatic updates."""

import pytest

from services.agent_updates import AgentUpdateService
from test_api import call, human
from test_commands import clock, enrol, make_app, open_envelope  # noqa: F401

SHA = "ab" * 32


class FakeBucket:
    def __init__(self):
        self.objects = {}

    def put(self, v="1.1.0", size=12_345_678, sha=SHA, manifest_size=None):
        self.objects[f"agent/hachiman-agent-{v}.tar.gz"] = size
        self.objects[f"agent/hachiman-agent-{v}.json"] = {"version": v, "sha256": sha, "size": manifest_size or size, "commit": "abc"}

    async def manifest(self, key):
        m = self.objects.get(key)
        return m if isinstance(m, dict) else None

    async def size(self, key):
        s = self.objects.get(key)
        return s if isinstance(s, int) else None

    async def keys(self, prefix):
        return [k for k in self.objects if k.startswith(prefix)]


@pytest.fixture
def bucket():
    b = FakeBucket()
    b.put()
    return b


@pytest.fixture
def app(d1, clock, bucket):
    return make_app(d1, clock, release_store=bucket)


def release(v="1.1.0", **over):
    return {"version": v, "sha256": SHA, "size": 12_345_678, **over}


async def set_version(db, dev, version):
    await db.table("devices").where("id", dev["device_id"]).update({"agent_version": version})


async def test_register_deploy_and_device_receives_a_signed_update(app, db):
    st, ov, _ = await call(app, "GET", "/api/v1/agent-releases", token=human("boss"))
    assert ov["available"] == ["1.1.0"] and ov["releases"] == []
    st, r, _ = await call(app, "POST", "/api/v1/agent-releases", body={"version": "1.1.0"}, token=human("boss"))
    assert st == 201 and r["sha256"] == SHA
    st, _, _ = await call(app, "POST", "/api/v1/agent-releases", body={"version": "1.1.0"}, token=human("boss"))
    assert st == 409
    mac, done = await enrol(app), await enrol(app)
    await set_version(db, done, "1.1.0")  # already current: skipped
    phone = await enrol(app, "ios")  # never targeted
    st, out, _ = await call(app, "POST", "/api/v1/agent-releases/1.1.0/deploy", body={}, token=human("boss"))
    assert out == {"issued": 1, "up_to_date": 1, "over_limit": False}
    st, polled, _ = await call(app, "GET", "/api/v1/device/commands", device=mac["credential"])
    cmd = open_envelope(polled["items"][0])
    assert cmd["action"] == "update_agent" and cmd["params"] == release()
    st, ov, _ = await call(app, "GET", "/api/v1/agent-releases", token=human("boss"))
    assert ov["releases"][0]["version"] == "1.1.0" and ov["available"] == [] and ov["fleet_versions"] == {"1.0.0": 1, "1.1.0": 1}
    # The Mac downloads it from the console: the app hands the bucket key to the Worker entry to stream.
    resp = await app.handle(__import__("api.http", fromlist=["Request"]).Request(
        method="GET", path="/api/v1/device/agent-releases/1.1.0", query_string="", body=b"",
        headers={"authorization": f"Bearer {mac['credential']}"}))
    assert resp.status == 200 and resp.stream_key == "agent/hachiman-agent-1.1.0.tar.gz" and resp.headers["content-length"] == "12345678"
    st, _, _ = await call(app, "GET", "/api/v1/device/agent-releases/9.9.9", device=mac["credential"])
    assert st == 404
    st, _, _ = await call(app, "GET", "/api/v1/device/agent-releases/1.1.0", device=phone["credential"])
    assert st == 404  # Macs only


async def test_admins_cant_hand_craft_update_commands(app):
    mac = await enrol(app)
    st, err, _ = await call(app, "POST", f"/api/v1/devices/{mac['device_id']}/actions",
                            body={"action": "update_agent", "params": release(url="https://evil.example/x.tar.gz")}, token=human("boss"))
    assert st == 422


async def test_registration_needs_a_consistent_upload(app, bucket):
    st, err, _ = await call(app, "POST", "/api/v1/agent-releases", body={"version": "2.0.0"}, token=human("boss"))
    assert st == 404 and err["error"]["code"] == "release_not_uploaded"
    bucket.put("2.0.0", size=100, manifest_size=999)
    st, err, _ = await call(app, "POST", "/api/v1/agent-releases", body={"version": "2.0.0"}, token=human("boss"))
    assert st == 409 and err["error"]["code"] == "release_size_mismatch"
    bucket.put("3.0.0", sha="XYZ")
    st, _, _ = await call(app, "POST", "/api/v1/agent-releases", body={"version": "3.0.0"}, token=human("boss"))
    assert st == 422
    for bad in [{"version": "1.1"}, {"version": "1.1.0", "sha256": SHA}, {}]:
        st, _, _ = await call(app, "POST", "/api/v1/agent-releases", body=bad, token=human("boss"))
        assert st == 422, bad


async def test_no_bucket_fails_closed(d1, clock):
    app = make_app(d1, clock)
    st, err, _ = await call(app, "POST", "/api/v1/agent-releases", body={"version": "1.1.0"}, token=human("boss"))
    assert st == 503 and err["error"]["code"] == "releases_not_configured"


async def test_automatic_updates_are_bounded_and_retried(app, clock, db):
    await call(app, "POST", "/api/v1/agent-releases", body={"version": "1.1.0"}, token=human("boss"))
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
