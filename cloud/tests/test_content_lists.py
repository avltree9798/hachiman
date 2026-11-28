"""Content lists: ad rules uploaded in chunks and signed on publish; malicious hosts
collected by the cron job and served as signed, device-bound pages."""

import base64
import hashlib
import json

from services import content_lists as cl
from services.content_lists import ThreatFeed, blockable, canonical_host, parse_urlhaus_recent
from test_api import call, human
from test_commands import app, clock, enrol, open_envelope  # noqa: F401

RULES = json.dumps([{"trigger": {"url-filter": "ads\\.example"}, "action": {"type": "block"}}] * 9000).encode()


async def upload(app, data=RULES, rules=9000, publish=True, token=None):
    token = token or human("boss")
    n = -(-len(data) // cl.CHUNK_BYTES)
    st, d, _ = await call(app, "POST", "/api/v1/content-lists/adblock", body={"size": len(data), "chunk_count": n, "rule_count": rules}, token=token)
    assert st == 201, d
    for i in range(n):
        part = data[i * cl.CHUNK_BYTES:(i + 1) * cl.CHUNK_BYTES]
        st, out, _ = await call(app, "PUT", f"/api/v1/content-lists/{d['id']}/chunks/{i}", body={"data": base64.b64encode(part).decode()}, token=token)
        assert st == 200, out
    if publish:
        st, out, _ = await call(app, "POST", f"/api/v1/content-lists/{d['id']}/publish", body={}, token=token)
        assert st == 200, out
    return d


async def test_publish_then_device_reassembles_and_verifies(app):
    assert len(RULES) > cl.CHUNK_BYTES  # exercises more than one chunk
    d = await upload(app)
    dev = await enrol(app, "ios")
    st, idx, _ = await call(app, "GET", "/api/v1/device/lists", device=dev["credential"])
    assert st == 200 and idx["adblock"]["version"] == 1
    m = open_envelope(idx["adblock"]["manifest"])  # verifies the signature
    assert m["type"] == "hachiman.list" and m["deployment_id"] == "deployment-acme" and m["name"] == "adblock" and m["id"] == d["id"]
    got = b""
    for i, c in enumerate(m["chunks"]):
        st, ch, _ = await call(app, "GET", f"/api/v1/device/lists/{m['id']}/chunks/{i}", device=dev["credential"])
        raw = base64.b64decode(ch["data"])
        assert hashlib.sha256(raw).hexdigest() == c["sha256"]
        got += raw
    assert got == RULES and m["size"] == len(RULES)


async def test_versions_only_go_up_and_drafts_are_invisible(app):
    await upload(app)
    d2 = await upload(app, publish=False)
    dev = await enrol(app, "ios")
    st, idx, _ = await call(app, "GET", "/api/v1/device/lists", device=dev["credential"])
    assert idx["adblock"]["version"] == 1  # draft not served
    st, _, _ = await call(app, "GET", f"/api/v1/device/lists/{d2['id']}/chunks/0", device=dev["credential"])
    assert st == 404
    st, _, _ = await call(app, "POST", f"/api/v1/content-lists/{d2['id']}/publish", body={}, token=human("boss"))
    st, idx, _ = await call(app, "GET", "/api/v1/device/lists", device=dev["credential"])
    assert idx["adblock"]["version"] == 2
    st, ov, _ = await call(app, "GET", "/api/v1/content-lists", token=human("boss"))
    assert [(l["version"], l["status"]) for l in ov["lists"]] == [(2, "published"), (1, "superseded")]


async def test_incomplete_or_wrong_sized_uploads_are_refused(app):
    n = 2
    st, d, _ = await call(app, "POST", "/api/v1/content-lists/adblock",
                          body={"size": cl.CHUNK_BYTES + 10, "chunk_count": n, "rule_count": 5}, token=human("boss"))
    st, err, _ = await call(app, "PUT", f"/api/v1/content-lists/{d['id']}/chunks/0", body={"data": base64.b64encode(b"short").decode()}, token=human("boss"))
    assert st == 422
    st, err, _ = await call(app, "POST", f"/api/v1/content-lists/{d['id']}/publish", body={}, token=human("boss"))
    assert st == 409 and err["error"]["code"] == "incomplete_upload"
    st, _, _ = await call(app, "POST", "/api/v1/content-lists/adblock", body={"size": 10, "chunk_count": 5, "rule_count": 1}, token=human("boss"))
    assert st == 422
    st, _, _ = await call(app, "POST", "/api/v1/content-lists/other", body={"size": 10, "chunk_count": 1, "rule_count": 1}, token=human("boss"))
    assert st == 404


async def test_only_admins_publish(app):
    st, _, _ = await call(app, "POST", "/api/v1/content-lists/adblock", body={"size": 10, "chunk_count": 1, "rule_count": 1},
                          token=human("someone-else"))
    assert st in (401, 403)


# ---- malicious hosts


def test_host_filtering():
    assert canonical_host("Evil.Example.") == "evil.example"
    assert canonical_host("1.2.3.4") is None and canonical_host("bad_x.example") is None
    pop = frozenset({"google.com", "000webhostapp.com"})
    assert not blockable("drive.google.com", pop) and not blockable("google.com", pop)
    assert not blockable("raw.githubusercontent.com", pop) and not blockable("githubusercontent.com", pop)
    assert blockable("evil.000webhostapp.com", pop) and not blockable("000webhostapp.com", pop)
    assert blockable("phish.example", pop)


def test_urlhaus_parsing_keeps_online_hosts():
    obj = {"query_status": "ok", "urls": [
        {"url": "http://bad.example/a.exe", "url_status": "online"}, {"url": "http://gone.example/a", "url_status": "offline"},
        {"url": "http://1.2.3.4/a", "url_status": "online"}, {"url": "https://github.com/x/y/raw/a.exe", "url_status": "online"},
        {"url": "http://bad.example/b.exe", "url_status": "online"}]}
    assert parse_urlhaus_recent(obj) == ["bad.example"]


async def test_feed_ingests_expires_and_serves_signed_pages(app, clock, db, monkeypatch):
    calls = []

    async def fetch(url, headers):
        calls.append((url, headers))
        return {"query_status": "ok", "urls": [{"url": f"http://h{i:04d}.example/x", "url_status": "online"} for i in range(150)]}

    assert (await ThreatFeed(db, clock, auth_key=None, fetch_json=fetch).run()) == {"skipped": "not_configured"}
    out = await ThreatFeed(db, clock, auth_key="k", fetch_json=fetch).run()
    assert out["hosts"] == 150 and calls[0][1] == {"Auth-Key": "k"}

    monkeypatch.setattr(cl, "PAGE_HOSTS", 100)
    dev = await enrol(app, "ios")
    st, p1, _ = await call(app, "GET", "/api/v1/device/threat-hosts", device=dev["credential"])
    b1 = open_envelope(p1)
    assert b1["type"] == "hachiman.threat_page" and b1["device_id"] == dev["device_id"] and b1["after"] == ""
    assert len(b1["hosts"]) == 100 and b1["next"] == "h0099.example"
    st, p2, _ = await call(app, "GET", "/api/v1/device/threat-hosts?after=h0099.example", device=dev["credential"])
    b2 = open_envelope(p2)
    assert len(b2["hosts"]) == 50 and b2["next"] is None

    clock.advance(days=31)  # nothing new reported for a month: hosts age out
    async def empty(url, headers):
        return {"query_status": "ok", "urls": []}
    await ThreatFeed(db, clock, auth_key="k", fetch_json=empty).run()
    st, ov, _ = await call(app, "GET", "/api/v1/content-lists", token=human("boss"))
    assert ov["threat"]["host_count"] == 0


async def test_feed_reports_abusech_answers(app, clock, db):
    from services.content_lists import FeedError

    async def denied(url, headers):
        raise FeedError(403, "unknown_auth_key")
    assert (await ThreatFeed(db, clock, auth_key="k", fetch_json=denied).run()) == {"error": "HTTP 403: unknown_auth_key"}
    st, ov, _ = await call(app, "GET", "/api/v1/content-lists", token=human("boss"))
    assert ov["threat"]["last_error"] == "HTTP 403: unknown_auth_key"

    async def odd(url, headers):
        return {"query_status": "illegal_limit"}
    assert (await ThreatFeed(db, clock, auth_key="k", fetch_json=odd).run()) == {"error": "HTTP 200: illegal_limit"}

    async def quiet(url, headers):
        return {"query_status": "no_results"}
    assert (await ThreatFeed(db, clock, auth_key="k", fetch_json=quiet).run())["hosts"] == 0
    assert FeedError(500, "<script>").code == "HTTP 500"  # only plain status words are shown


async def test_feed_failure_is_recorded_without_the_key(app, clock, db):
    async def boom(url, headers):
        raise RuntimeError("HTTP 401 for key k-secret")
    out = await ThreatFeed(db, clock, auth_key="k-secret", fetch_json=boom).run()
    assert out == {"error": "RuntimeError"}
    row = await db.table("threat_feed_state").where("id", "urlhaus").first()
    assert row["last_error"] == "RuntimeError" and "k-secret" not in json.dumps(row)
