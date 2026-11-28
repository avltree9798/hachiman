"""Alert delivery (Slack/Discord/signed webhooks) and alert exceptions."""

import hashlib
import hmac
import json
import uuid

import pytest

from services.ingestion import canonical_digest
from services.notifications import NotificationService
from test_api import call, human
from test_auto_response import set_policy
from test_commands import clock, enrol, make_app, open_envelope  # noqa: F401

SHA = "cd" * 32


class Hook:
    def __init__(self, status=200):
        self.calls, self.status = [], status

    async def __call__(self, url, headers, body):
        self.calls.append((url, headers, body))
        return self.status, "ok"


@pytest.fixture
def hook():
    return Hook()


@pytest.fixture
def app(d1, clock, hook):
    return make_app(d1, clock, http_post=hook)


async def upload(app, dev, rule="PERS-001", severity="high", evidence=None, sha=SHA):
    alert = {"alert_id": str(uuid.uuid4()), "rule_id": rule, "rule_version": 1, "severity": severity, "confidence": "high",
             "first_seen_at": "2026-11-28T11:00:00.000000Z", "last_seen_at": "2026-11-28T11:00:00.000000Z", "count": 1,
             "summary": "Login item added", "evidence": evidence or {}, "source_revision": 1}
    if sha:
        alert["target_sha256"] = sha
    item = {"message_id": str(uuid.uuid4()), "payload_digest": canonical_digest(alert), "alert": alert}
    st, out, _ = await call(app, "POST", "/api/v1/device/alerts/batch", body={"schema_version": 1, "items": [item]}, device=dev["credential"])
    assert st == 200 and out["items"][0]["status"] == "accepted", out
    return alert["alert_id"]


async def channel(app, **over):
    body = {"name": "SOC", "kind": "webhook", "url": "https://siem.example.com/hec", "min_severity": "medium", **over}
    st, out, _ = await call(app, "POST", "/api/v1/notification-channels", body=body, token=human("boss"))
    assert st == 201, out
    return out


async def test_webhook_gets_a_signed_alert_immediately(app, hook):
    ch = await channel(app, auth_header="Splunk tok-123", include_evidence=True)
    assert ch["url"] == "https://siem.example.com/…/hec" and "signing_secret" in ch and ch["has_auth_header"]
    dev = await enrol(app)
    aid = await upload(app, dev, evidence={"process": {"signing_id": "com.evil"}})
    url, headers, body = hook.calls[0]
    assert url == "https://siem.example.com/hec" and headers["authorization"] == "Splunk tok-123"
    expect = "sha256=" + hmac.new(ch["signing_secret"].encode(), headers["x-hachiman-timestamp"].encode() + b"." + body, hashlib.sha256).hexdigest()
    assert headers["x-hachiman-signature"] == expect
    payload = json.loads(body)
    assert payload["alert_id"] == aid and payload["severity"] == "high" and payload["evidence"] == {"process": {"signing_id": "com.evil"}}
    assert payload["url"].endswith(f"/#/alert/{aid}")
    st, listed, _ = await call(app, "GET", "/api/v1/notification-channels", token=human("boss"))
    item = listed["items"][0]
    assert "signing_secret" not in item and "tok-123" not in json.dumps(listed) and item["last_status"] == "sent"


async def test_severity_threshold_and_slack_format(app, hook):
    await channel(app, kind="slack", url="https://hooks.slack.com/services/T/B/x", min_severity="critical")
    dev = await enrol(app)
    await upload(app, dev, severity="high")
    assert hook.calls == []
    await upload(app, dev, severity="critical")
    assert json.loads(hook.calls[0][2])["text"].startswith("*[CRITICAL] Login item added*")


async def test_failed_delivery_is_retried_by_cron_with_backoff(app, clock, db, hook):
    hook.status = 503
    await channel(app)
    dev = await enrol(app)
    await upload(app, dev)
    svc = NotificationService(db, clock, post=hook, console_url="https://c.example")
    assert (await svc.deliver())["retry"] == 0  # not due yet
    clock.advance(minutes=2)
    hook.status = 200
    assert (await svc.deliver())["sent"] == 1
    assert len(hook.calls) == 2


@pytest.mark.parametrize("body", [
    {"kind": "slack", "url": "https://evil.example/services/x"},
    {"kind": "discord", "url": "https://discord.com/other"},
    {"url": "http://siem.example.com/x"},
    {"url": "https://10.0.0.1/x"},
    {"url": "https://localhost/x"},
    {"url": "https://user:pw@siem.example.com/x"},
    {"kind": "slack", "url": "https://hooks.slack.com/services/x", "auth_header": "x"},
    {"min_severity": "urgent"},
    {"auth_header": "a\r\nX-Injected: 1"},
])
async def test_channel_validation(app, body):
    base = {"name": "x", "kind": "webhook", "url": "https://siem.example.com/x", "min_severity": "low"}
    st, _, _ = await call(app, "POST", "/api/v1/notification-channels", body={**base, **body}, token=human("boss"))
    assert st == 422, body


async def test_exception_suppresses_alert_notification_and_auto_response(app, hook):
    await channel(app)
    await set_policy(app, {"PERS-001": "contain"})
    st, exc, _ = await call(app, "POST", "/api/v1/alert-exceptions", token=human("boss"), body={
        "rule_id": "PERS-001", "match_type": "signing_id", "value": "com.vendor.updater", "reason": "vendor's own updater"})
    assert st == 201
    dev = await enrol(app)
    aid = await upload(app, dev, evidence={"persistence": {"label": "x"}, "process": {"signing_id": "com.vendor.updater"}})
    st, a, _ = await call(app, "GET", f"/api/v1/alerts/{aid}", token=human("boss"))
    assert a["status"] == "false_positive" and a["status_reason"] == f"exception:{exc['id']}"
    assert hook.calls == []  # no notification
    st, cmds, _ = await call(app, "GET", "/api/v1/device/commands", device=dev["credential"])
    assert cmds["items"] == []  # no automatic containment
    await upload(app, dev, evidence={"process": {"signing_id": "com.other"}})  # not excepted
    assert len(hook.calls) == 1 and [open_envelope(c)["action"] for c in (await call(app, "GET", "/api/v1/device/commands", device=dev["credential"]))[1]["items"]] == ["contain_executable"]
    st, listed, _ = await call(app, "GET", "/api/v1/alert-exceptions", token=human("boss"))
    assert listed["items"][0]["hits"] == 1


async def test_exception_matching_rules(app, clock):
    dev = await enrol(app)

    async def make(**body):
        st, out, _ = await call(app, "POST", "/api/v1/alert-exceptions", token=human("boss"), body={"reason": "r", **body})
        return st, out

    assert (await make(rule_id="*", match_type="sha256", value=SHA))[0] == 201
    aid = await upload(app, dev, rule="EXEC-003")
    st, a, _ = await call(app, "GET", f"/api/v1/alerts/{aid}", token=human("boss"))
    assert a["status"] == "false_positive"
    st, ex = await make(rule_id="NET-001", match_type="path_prefix", value="/Applications/Tool.app", expires_at="2026-11-28T12:30:00Z")
    assert st == 201
    aid = await upload(app, dev, rule="NET-001", sha=None, evidence={"process": {"executable_path": "/Applications/Tool.app/Contents/MacOS/tool"}})
    assert (await call(app, "GET", f"/api/v1/alerts/{aid}", token=human("boss")))[1]["status"] == "false_positive"
    aid = await upload(app, dev, rule="NET-001", sha=None, evidence={"process": {"executable_path": "/Applications/Tool.application/x"}})
    assert (await call(app, "GET", f"/api/v1/alerts/{aid}", token=human("boss")))[1]["status"] == "open"  # a prefix, not a substring
    clock.advance(hours=1)  # expired
    aid = await upload(app, dev, rule="NET-001", sha=None, evidence={"process": {"executable_path": "/Applications/Tool.app/x"}})
    assert (await call(app, "GET", f"/api/v1/alerts/{aid}", token=human("boss")))[1]["status"] == "open"


@pytest.mark.parametrize("body", [
    {"rule_id": "*", "match_type": "path_prefix", "value": "/Applications/X.app"},  # too broad for every rule
    {"rule_id": "PERS-001", "match_type": "path_prefix", "value": "/Applications"},  # too shallow
    {"rule_id": "PERS-001", "match_type": "path_prefix", "value": "/Users/../etc/x"},
    {"rule_id": "PERS-001", "match_type": "sha256", "value": "nothex"},
    {"rule_id": "PERS-001", "match_type": "team_id", "value": "lower"},
    {"rule_id": "bad rule", "match_type": "sha256", "value": SHA},
    {"rule_id": "PERS-001", "match_type": "cdhash", "value": "x"},
])
async def test_exception_validation(app, body):
    st, _, _ = await call(app, "POST", "/api/v1/alert-exceptions", token=human("boss"), body={"reason": "r", **body})
    assert st == 422, body


async def test_related_alerts_timeline_and_other_devices(app, clock):
    a, b = await enrol(app), await enrol(app)
    first = await upload(app, a)
    clock.advance(hours=2)
    second = await upload(app, a, rule="NET-001", sha=None)
    clock.advance(days=3)
    await upload(app, a, rule="NET-001", sha=None)  # outside the ±24h window
    other = await upload(app, b)  # same executable on another Mac
    st, rel, _ = await call(app, "GET", f"/api/v1/alerts/{first}/related", token=human("boss"))
    assert st == 200
    assert [x["id"] for x in rel["timeline"]] == [first, second]
    assert [x["id"] for x in rel["other_devices"]] == [other] and rel["devices_affected"] == 1
