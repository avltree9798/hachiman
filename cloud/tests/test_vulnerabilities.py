"""Known-exploited vulnerabilities: inventory from collect_software, NVD lookups, views."""

from services import vulnerabilities as vm
from services.vulnerabilities import VulnerabilityService, cpe, decode_apps, macos_cpe, parse_nvd
from test_api import call, human
from test_commands import app, clock, enrol, open_envelope  # noqa: F401

OUTPUT = {"columns": ["name", "bundle_id", "version", "path", "team_id", "signature", "notarized"],
          "strings": ["Google Chrome", "com.google.Chrome", "120.0.6099.109", "/Applications/Google Chrome.app", "EQHXZ8M8AV", "valid",
                      "Notes", "com.apple.Notes", "4.11"],
          "apps": [[0, 1, 2, 3, 4, 5, True], [6, 7, 8, -1, -1, 5, True]], "truncated": False}
NVD_REPLY = {"totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-2023-7024", "cisaVulnerabilityName": "Google Chromium WebRTC Heap Buffer Overflow",
                                                            "cisaExploitAdd": "2023-12-21", "cisaActionDue": "2024-01-11"}}]}


def test_parsing_helpers():
    apps = decode_apps(OUTPUT)
    assert apps[0] == {"name": "Google Chrome", "bundle_id": "com.google.Chrome", "version": "120.0.6099.109"}
    assert macos_cpe("26.1") == "cpe:2.3:o:apple:macos:26.1:*:*:*:*:*:*:*" and macos_cpe("garbage") is None
    assert cpe("a", "zoom", "meetings", "6.2.11") == "cpe:2.3:a:zoom:meetings:6.2.11:*:*:*:*:*:*:*"
    assert parse_nvd(NVD_REPLY)[0]["id"] == "CVE-2023-7024"
    assert parse_nvd({"vulnerabilities": [{"cve": {"id": "not-a-cve"}}]}) == []


async def test_inventory_lookup_and_views(app, clock, db):
    mac = await enrol(app)
    # The cron job asks each Mac for its apps once a day (a signed command).
    assert (await VulnerabilityService(db, clock).request_inventories(app.commands(type("C", (), {"db": db})())))["requested"] == 1
    assert (await VulnerabilityService(db, clock).request_inventories(app.commands(type("C", (), {"db": db})())))["requested"] == 0
    st, polled, _ = await call(app, "GET", "/api/v1/device/commands", device=mac["credential"])
    cmd = open_envelope(polled["items"][0])
    assert cmd["action"] == "collect_software"
    st, out, _ = await call(app, "POST", f"/api/v1/device/commands/{cmd['command_id']}/result", device=mac["credential"],
                            body={"status": "succeeded", "output": OUTPUT})
    assert st == 200 and "output" not in out and "action" not in out
    asked = []

    async def nvd(url, headers):
        asked.append(url)
        return NVD_REPLY if "google:chrome" in url else {"vulnerabilities": []}

    out = await VulnerabilityService(db, clock, get=nvd).refresh()
    assert out["looked_up"] == 2  # Chrome 120 and the Mac's macOS version (Notes isn't a tracked product)
    assert all(u.startswith(vm.NVD) for u in asked)
    assert (await VulnerabilityService(db, clock, get=nvd).refresh())["looked_up"] == 0  # cached for a day
    st, dv, _ = await call(app, "GET", f"/api/v1/devices/{mac['device_id']}/vulnerabilities", token=human("boss"))
    chrome = next(i for i in dv["items"] if i["bundle_id"] == "com.google.Chrome")
    assert [c["id"] for c in chrome["cves"]] == ["CVE-2023-7024"] and dv["exposed"] == 1
    st, fl, _ = await call(app, "GET", "/api/v1/vulnerabilities", token=human("boss"))
    assert fl["items"][0]["product"] == "Google Chrome" and fl["items"][0]["device_count"] == 1


async def test_lookup_failures_are_recorded_not_fatal(app, clock, db):
    mac = await enrol(app)
    await VulnerabilityService(db, clock).save_inventory(mac["device_id"], OUTPUT)

    async def down(url, headers):
        raise RuntimeError("HTTP 503")

    out = await VulnerabilityService(db, clock, get=down).refresh()
    assert out["looked_up"] == 0
    st, dv, _ = await call(app, "GET", f"/api/v1/devices/{mac['device_id']}/vulnerabilities", token=human("boss"))
    assert all(i["error"] == "RuntimeError" for i in dv["items"])


async def test_failed_lookups_retry_within_the_hour(app, clock, db):
    mac = await enrol(app)
    await VulnerabilityService(db, clock).save_inventory(mac["device_id"], OUTPUT)

    async def down(url, headers):
        raise RuntimeError("HTTP 403")

    async def up(url, headers):
        return {"vulnerabilities": []}

    await VulnerabilityService(db, clock, get=down).refresh()
    assert (await VulnerabilityService(db, clock, get=up).refresh())["looked_up"] == 0  # not yet
    clock.advance(minutes=61)
    assert (await VulnerabilityService(db, clock, get=up).refresh())["looked_up"] == 2
