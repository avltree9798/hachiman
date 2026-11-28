import uuid

import pytest

from services.ingestion import canonical_digest
from test_api import ORIGIN, app, call, clock, enrol_device, human  # noqa: F401  (fixtures)

ADMIN = "boss"


async def make_group(app, name="Finance", **extra):
    st, g, _ = await call(app, "POST", "/api/v1/groups", body={"name": name, **extra}, token=human(ADMIN))
    assert st == 201, g
    return g


async def assign(app, device_id, group_id):
    return await call(app, "PUT", f"/api/v1/devices/{device_id}/group", body={"group_id": group_id}, token=human(ADMIN))


async def send_alert(app, cred):
    alert = {
        "alert_id": str(uuid.uuid4()), "rule_id": "EXEC-003", "rule_version": 1, "severity": "high", "confidence": "high",
        "first_seen_at": "2026-11-27T11:00:00.000000Z", "last_seen_at": "2026-11-27T11:00:00.000000Z", "count": 1,
        "summary": "x", "evidence": {}, "source_revision": 1,
    }
    item = {"message_id": str(uuid.uuid4()), "payload_digest": canonical_digest(alert), "alert": alert}
    st, out, _ = await call(app, "POST", "/api/v1/device/alerts/batch", body={"schema_version": 1, "items": [item]}, device=cred)
    assert st == 200 and out["items"][0]["status"] == "accepted", out
    return alert["alert_id"]


async def test_create_list_rename_delete_group_with_counts(app):
    g = await make_group(app, "Finance", description="Finance laptops")
    assert g["name"] == "Finance" and g["description"] == "Finance laptops" and g["device_count"] == 0
    dev = await enrol_device(app)
    st, _, _ = await assign(app, dev["device_id"], g["id"])
    assert st == 200
    st, out, _ = await call(app, "GET", "/api/v1/groups", token=human(ADMIN))
    assert st == 200 and out["items"][0]["device_count"] == 1
    st, out, _ = await call(app, "PATCH", f"/api/v1/groups/{g['id']}", body={"name": "Finance EU"}, token=human(ADMIN))
    assert st == 200 and out["name"] == "Finance EU"
    st, _, _ = await call(app, "DELETE", f"/api/v1/groups/{g['id']}", token=human(ADMIN))
    assert st == 200
    st, d, _ = await call(app, "GET", f"/api/v1/devices/{dev['device_id']}", token=human(ADMIN))
    assert d["group"] is None  # deleting a group leaves its devices ungrouped, not dangling


@pytest.mark.parametrize("body", [{}, {"name": ""}, {"name": "x" * 65}, {"name": "ok", "evil": 1}, {"name": 5},
                                  {"name": "ok", "description": "d" * 257}, {"name": "tab\tname"}])
async def test_group_validation(app, body):
    st, out, _ = await call(app, "POST", "/api/v1/groups", body=body, token=human(ADMIN))
    assert st == 422, out


async def test_group_names_are_unique_case_insensitively(app):
    await make_group(app, "Finance")
    st, out, _ = await call(app, "POST", "/api/v1/groups", body={"name": "finance"}, token=human(ADMIN))
    assert st == 409 and out["error"]["code"] == "conflict"


async def test_only_admins_change_groups(app):
    g = await make_group(app)
    await call(app, "POST", "/api/v1/memberships", body={"oidc_subject": "ana", "role": "analyst"}, token=human(ADMIN))
    dev = await enrol_device(app)
    for method, path, body in [
        ("POST", "/api/v1/groups", {"name": "x"}),
        ("PATCH", f"/api/v1/groups/{g['id']}", {"name": "y"}),
        ("DELETE", f"/api/v1/groups/{g['id']}", None),
        ("PUT", f"/api/v1/devices/{dev['device_id']}/group", {"group_id": g["id"]}),
    ]:
        st, _, _ = await call(app, method, path, body=body, token=human("ana"))
        assert st == 403, (method, path)
    st, out, _ = await call(app, "GET", "/api/v1/groups", token=human("ana"))
    assert st == 200 and len(out["items"]) == 1


async def test_assign_to_unknown_group_or_device_is_404(app):
    dev = await enrol_device(app)
    st, _, _ = await assign(app, dev["device_id"], str(uuid.uuid4()))
    assert st == 404
    g = await make_group(app)
    st, _, _ = await assign(app, str(uuid.uuid4()), g["id"])
    assert st == 404
    st, _, _ = await call(app, "PUT", f"/api/v1/devices/{dev['device_id']}/group", body={"group_id": "nope"}, token=human(ADMIN))
    assert st == 422


async def test_devices_and_alerts_filter_by_group_and_follow_reassignment(app):
    g1, g2 = await make_group(app, "A"), await make_group(app, "B")
    d1, d2 = await enrol_device(app), await enrol_device(app)
    await assign(app, d1["device_id"], g1["id"])
    a1 = await send_alert(app, d1["credential"])  # new alerts take the device's current group
    await send_alert(app, d2["credential"])
    st, out, _ = await call(app, "GET", f"/api/v1/devices?group_id={g1['id']}", token=human(ADMIN))
    assert [x["id"] for x in out["items"]] == [d1["device_id"]] and out["items"][0]["group"]["name"] == "A"
    st, out, _ = await call(app, "GET", "/api/v1/devices?group_id=none", token=human(ADMIN))
    assert [x["id"] for x in out["items"]] == [d2["device_id"]]
    st, out, _ = await call(app, "GET", f"/api/v1/alerts?group_id={g1['id']}", token=human(ADMIN))
    assert [x["id"] for x in out["items"]] == [a1]
    # Moving the device moves its alerts too.
    await assign(app, d1["device_id"], g2["id"])
    st, out, _ = await call(app, "GET", f"/api/v1/alerts?group_id={g1['id']}", token=human(ADMIN))
    assert out["items"] == []
    st, out, _ = await call(app, "GET", f"/api/v1/alerts?group_id={g2['id']}", token=human(ADMIN))
    assert [x["id"] for x in out["items"]] == [a1]
    # Ungrouping and deleting a group clear alert membership.
    await call(app, "DELETE", f"/api/v1/groups/{g2['id']}", token=human(ADMIN))
    st, out, _ = await call(app, "GET", f"/api/v1/alerts?group_id={g2['id']}", token=human(ADMIN))
    assert out["items"] == []
    st, _, _ = await call(app, "GET", "/api/v1/alerts?group_id=bad", token=human(ADMIN))
    assert st == 422


async def test_group_changes_are_audited(app):
    g = await make_group(app)
    dev = await enrol_device(app)
    await assign(app, dev["device_id"], g["id"])
    await assign(app, dev["device_id"], None)
    await call(app, "DELETE", f"/api/v1/groups/{g['id']}", token=human(ADMIN))
    st, out, _ = await call(app, "GET", "/api/v1/audit", token=human(ADMIN))
    actions = [r["action"] for r in out["items"]]
    for a in ("group.create", "device.group_assign", "device.group_clear", "group.delete"):
        assert a in actions, a
