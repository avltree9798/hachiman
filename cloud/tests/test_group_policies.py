"""Per-group policy (rule toggles, severity overrides, response options), delivered signed."""

import base64
import json
from pathlib import Path

import pytest

from test_api import call, human
from test_commands import PUB, app, clock, enrol, make_app  # noqa: F401  (fixtures)

ROOT = Path(__file__).resolve().parents[2]


def open_config(env):
    raw = base64.b64decode(env["payload"])
    PUB.verify(base64.b64decode(env["signature"]), raw)
    return json.loads(raw)


def test_rule_catalog_matches_the_built_bundle():
    from rule_catalog_data import CATALOG_JSON

    bundle = json.loads((ROOT / "rules/dist/endpoint-rules.json").read_text())
    assert {r["id"] for r in json.loads(CATALOG_JSON)["rules"]} == {r["id"] for r in bundle["rules"]}, "run scripts/vendor_rules.py"


async def test_catalog_endpoint(app):
    st, out, _ = await call(app, "GET", "/api/v1/rules", token=human("boss"))
    assert st == 200 and any(r["id"] == "EXEC-003" and r["severity"] == "high" for r in out["items"])


async def test_default_policy_is_permissive_and_versioned(app):
    st, out, _ = await call(app, "GET", "/api/v1/group-policies", token=human("boss"))
    assert st == 200
    default = next(p for p in out["items"] if p["scope"] == "default")
    assert default["version"] == 0 and default["settings"] == {"disabled_rules": [], "severity_overrides": {}, "allow_live_shell": False, "blocked_domains": [], "blocked_ips": [], "auto_response": {}}


async def test_update_validates_and_uses_optimistic_versions(app):
    body = {"settings": {"disabled_rules": ["DEV-002"], "severity_overrides": {"EXEC-001": "high"}, "allow_live_shell": True, "blocked_domains": [], "blocked_ips": [], "auto_response": {}}, "expected_version": 0}
    st, out, _ = await call(app, "PUT", "/api/v1/group-policies/default", body=body, token=human("boss"))
    assert st == 200 and out["version"] == 1
    st, out, _ = await call(app, "PUT", "/api/v1/group-policies/default", body=body, token=human("boss"))
    assert st == 409  # stale expected_version
    for bad in [
        {"disabled_rules": ["NOPE-999"], "severity_overrides": {}, "allow_live_shell": False, "blocked_domains": [], "blocked_ips": [], "auto_response": {}},
        {"disabled_rules": [], "severity_overrides": {"EXEC-001": "apocalyptic"}, "allow_live_shell": False, "blocked_domains": [], "blocked_ips": [], "auto_response": {}},
        {"disabled_rules": [], "severity_overrides": {}, "allow_live_shell": "yes"},
        {"disabled_rules": [], "severity_overrides": {}},
        {"disabled_rules": [], "severity_overrides": {}, "allow_live_shell": False, "run": "id"},
        {"disabled_rules": ["DEV-002"] * 2, "severity_overrides": {}, "allow_live_shell": False, "blocked_domains": [], "blocked_ips": [], "auto_response": {}},
    ]:
        st, out, _ = await call(app, "PUT", "/api/v1/group-policies/default", body={"settings": bad, "expected_version": 1}, token=human("boss"))
        assert st == 422, bad


async def test_only_admins_edit_policies(app):
    await call(app, "POST", "/api/v1/memberships", body={"oidc_subject": "ana", "role": "analyst"}, token=human("boss"))
    body = {"settings": {"disabled_rules": [], "severity_overrides": {}, "allow_live_shell": True, "blocked_domains": [], "blocked_ips": [], "auto_response": {}}, "expected_version": 0}
    st, _, _ = await call(app, "PUT", "/api/v1/group-policies/default", body=body, token=human("ana"))
    assert st == 403


async def test_device_gets_its_groups_policy_signed_or_the_default(app, clock):
    st, g, _ = await call(app, "POST", "/api/v1/groups", body={"name": "Finance"}, token=human("boss"))
    dev = await enrol(app)
    await call(app, "PUT", "/api/v1/group-policies/default", token=human("boss"),
               body={"settings": {"disabled_rules": ["DEV-002"], "severity_overrides": {}, "allow_live_shell": False, "blocked_domains": [], "blocked_ips": [], "auto_response": {}}, "expected_version": 0})
    st, env, _ = await call(app, "GET", "/api/v1/device/config", device=dev["credential"])
    p = open_config(env)
    assert p["type"] == "hachiman.config" and p["device_id"] == dev["device_id"] and p["deployment_id"] == "deployment-acme"
    assert p["scope"] == "default" and p["version"] == 1 and p["settings"]["disabled_rules"] == ["DEV-002"]
    # Group policy replaces the default for members.
    await call(app, "PUT", f"/api/v1/group-policies/{g['id']}", token=human("boss"),
               body={"settings": {"disabled_rules": [], "severity_overrides": {"EXEC-003": "critical"}, "allow_live_shell": True, "blocked_domains": [], "blocked_ips": [], "auto_response": {}}, "expected_version": 0})
    await call(app, "PUT", f"/api/v1/devices/{dev['device_id']}/group", body={"group_id": g["id"]}, token=human("boss"))
    clock.advance(seconds=1)
    st, env, _ = await call(app, "GET", "/api/v1/device/config", device=dev["credential"])
    p2 = open_config(env)
    assert p2["scope"] == g["id"] and p2["settings"]["severity_overrides"] == {"EXEC-003": "critical"} and p2["settings"]["allow_live_shell"] is True
    assert p2["issued_at"] > p["issued_at"]  # devices refuse anything older than what they applied


async def test_deleting_a_group_removes_its_policy(app):
    st, g, _ = await call(app, "POST", "/api/v1/groups", body={"name": "Temp"}, token=human("boss"))
    await call(app, "PUT", f"/api/v1/group-policies/{g['id']}", token=human("boss"),
               body={"settings": {"disabled_rules": [], "severity_overrides": {}, "allow_live_shell": True, "blocked_domains": [], "blocked_ips": [], "auto_response": {}}, "expected_version": 0})
    await call(app, "DELETE", f"/api/v1/groups/{g['id']}", token=human("boss"))
    st, out, _ = await call(app, "GET", "/api/v1/group-policies", token=human("boss"))
    assert [p["scope"] for p in out["items"]] == ["default"]
    st, _, _ = await call(app, "PUT", f"/api/v1/group-policies/{g['id']}", token=human("boss"),
                          body={"settings": {"disabled_rules": [], "severity_overrides": {}, "allow_live_shell": False, "blocked_domains": [], "blocked_ips": [], "auto_response": {}}, "expected_version": 0})
    assert st == 404


async def test_policy_changes_are_audited(app):
    await call(app, "PUT", "/api/v1/group-policies/default", token=human("boss"),
               body={"settings": {"disabled_rules": [], "severity_overrides": {}, "allow_live_shell": True, "blocked_domains": [], "blocked_ips": [], "auto_response": {}}, "expected_version": 0})
    st, out, _ = await call(app, "GET", "/api/v1/audit", token=human("boss"))
    row = next(r for r in out["items"] if r["action"] == "policy.update")
    assert "allow_live_shell" in row["detail"]


async def test_blocklists_are_normalised_and_delivered(app):
    body = {"settings": {"disabled_rules": [], "severity_overrides": {}, "allow_live_shell": False,
                         "blocked_domains": ["Evil.Example.", "evil.example", "c2.test"], "blocked_ips": ["203.0.113.9", "2001:DB8::1"], "auto_response": {}},
            "expected_version": 0}
    st, out, _ = await call(app, "PUT", "/api/v1/group-policies/default", body=body, token=human("boss"))
    assert st == 200, out
    assert out["settings"]["blocked_domains"] == ["c2.test", "evil.example"] and out["settings"]["blocked_ips"] == ["2001:db8::1", "203.0.113.9"]
    dev = await enrol(app)
    st, env, _ = await call(app, "GET", "/api/v1/device/config", device=dev["credential"])
    assert open_config(env)["settings"]["blocked_domains"] == ["c2.test", "evil.example"]
