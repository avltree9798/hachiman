"""Lists the console distributes to phones, signed with the action key.

Ad-blocking rules: an admin uploads a Safari content-blocker list from the dashboard
in base64 chunks (each well under the request and D1 row limits, so no request does
heavy work on the Free plan). Publishing signs a small manifest naming every chunk's
SHA-256; devices verify the manifest, then each chunk, then compile the list with
WebKit before installing it. Versions only go up, so an old list can't be replayed.

Malicious hosts: collected from abuse.ch URLhaus by the cron job (ThreatFeed) and
served as signed pages bound to the requesting device.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from datetime import timedelta
from typing import Any, Awaitable, Callable
from urllib.parse import urlsplit

from common import ApiError, Clock, fmt, new_id, not_found, schema_error
from db import Database
from popular_domains import POPULAR
from repositories import audit

LIST_NAMES = {"adblock"}
MAX_LIST_BYTES = 8 << 20
CHUNK_BYTES = 192 * 1024  # base64 ~256 KB: under the 320 KB body cap and D1's 2 MB row limit
MAX_CHUNKS = MAX_LIST_BYTES // CHUNK_BYTES + 1
MAX_RULES = 150_000  # Safari's limit per content blocker
KEEP_VERSIONS = 2
PAGE_HOSTS = 2000
PAGE_TTL = timedelta(hours=1)
MAX_HOSTS = 50_000  # two Safari rules each
HOST_RETENTION = timedelta(days=30)
UPSERT_ROWS = 30  # 3 columns x 30 = 90 bound parameters (D1 allows 100)
FEED_LIMIT = 200  # newest URLhaus entries per 15-minute tick
URLHAUS_RECENT = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/{n}/"
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
HOST_RE = re.compile(r"[a-z0-9.-]{1,253}\Z")

# Shared by many unrelated users: abuse.ch lists them when one user's file is bad,
# but blocking the host would break the service for everyone.
SHARED_HOSTS = frozenset("""
github.com raw.githubusercontent.com objects.githubusercontent.com release-assets.githubusercontent.com
gist.githubusercontent.com codeload.github.com gitlab.com bitbucket.org drive.google.com docs.google.com
sites.google.com storage.googleapis.com firebasestorage.googleapis.com drive.usercontent.google.com
cdn.discordapp.com media.discordapp.net dropbox.com www.dropbox.com dl.dropboxusercontent.com
onedrive.live.com 1drv.ms s3.amazonaws.com pastebin.com transfer.sh mediafire.com www.mediafire.com
archive.org cdn.jsdelivr.net unpkg.com telegra.ph t.me bit.ly t.co tinyurl.com
""".split())
# Give each customer a subdomain: a listed customer subdomain is blocked, the platform never is.
TENANT_PLATFORMS = frozenset("""
000webhostapp.com weebly.com weeblysite.com wixsite.com firebaseapp.com web.app pages.dev workers.dev
r2.dev github.io gitlab.io netlify.app vercel.app glitch.me herokuapp.com blogspot.com duckdns.org
ngrok.io ngrok-free.app azurewebsites.net appspot.com square.site godaddysites.com webflow.io
framer.app mybluehost.me myshopify.com
""".split())
_PROTECTED = SHARED_HOSTS | {".".join(h.split(".")[i:]) for h in SHARED_HOSTS for i in range(len(h.split(".")) - 1)}


# ------------------------------------------------------------------ host filtering (pure)


def canonical_host(raw: Any) -> str | None:
    """Matches the device's URLCanonicaliser.isCanonicalHostname."""
    if not isinstance(raw, str):
        return None
    h = raw.strip().lower().rstrip(".")
    if not 1 <= len(h) <= 253 or not h.isascii():
        return None
    labels = h.split(".")
    if len(labels) < 2 or not all(LABEL.match(l) for l in labels) or all(l.isdigit() for l in labels):
        return None
    return h


def blockable(host: str, popular: frozenset[str] = POPULAR) -> bool:
    """False when blocking `host` (and its subdomains) would hit a popular or shared service."""
    labels = host.split(".")
    chain = [".".join(labels[i:]) for i in range(len(labels) - 1)]  # host, then each parent
    if host in _PROTECTED or host in TENANT_PLATFORMS:
        return False
    tenant = next((i for i, p in enumerate(chain[1:], 1) if p in TENANT_PLATFORMS), None)
    considered = chain if tenant is None else chain[:tenant]
    return not any(p in popular for p in considered)


def parse_urlhaus_recent(obj: Any) -> list[str]:
    if isinstance(obj, dict) and obj.get("query_status") == "no_results":
        return []  # nothing new since the last call: not an error
    if not isinstance(obj, dict) or obj.get("query_status") != "ok" or not isinstance(obj.get("urls"), list):
        raise FeedError(200, obj.get("query_status") if isinstance(obj, dict) else None)
    out: list[str] = []
    for u in obj["urls"][:1000]:
        if not isinstance(u, dict) or u.get("url_status") != "online" or not isinstance(u.get("url"), str):
            continue
        try:
            host = urlsplit(u["url"]).hostname
        except ValueError:
            continue
        h = canonical_host(host)
        if h and blockable(h):
            out.append(h)
    return sorted(set(out))


# ------------------------------------------------------------------ cron: malicious hosts


FetchJson = Callable[[str, dict[str, str]], Awaitable[Any]]


class FeedError(Exception):
    """A non-success answer from the feed, safe to show (status and abuse.ch's query_status only, never the key)."""

    def __init__(self, status: int, query_status: Any = None) -> None:
        q = query_status if isinstance(query_status, str) and re.fullmatch(r"[a-z_]{1,40}", query_status) else None
        self.code = f"HTTP {status}" + (f": {q}" if q else "")
        super().__init__(self.code)


class ThreatFeed:
    def __init__(self, db: Database, clock: Clock, *, auth_key: str | None, fetch_json: FetchJson | None) -> None:
        self.db, self.clock, self.auth_key, self.fetch_json = db, clock, auth_key, fetch_json

    async def _state(self, **values: Any) -> None:
        await self.db.table("threat_feed_state").upsert([{"id": "urlhaus", **values}], unique_by="id")

    async def run(self) -> dict[str, Any]:
        if not self.auth_key or self.fetch_json is None:
            return {"skipped": "not_configured"}
        now = self.clock.now()
        try:
            obj = await self.fetch_json(URLHAUS_RECENT.format(n=FEED_LIMIT), {"Auth-Key": self.auth_key})
            hosts = parse_urlhaus_recent(obj)
        except FeedError as exc:
            await self._state(last_run_at=now, last_error=exc.code[:64])
            return {"error": exc.code}
        except Exception as exc:  # anything else: the type only; the key is never included
            await self._state(last_run_at=now, last_error=type(exc).__name__[:64])
            return {"error": type(exc).__name__}
        cutoff = fmt(self.clock.now_dt() - HOST_RETENTION)
        await self.db.table("threat_hosts").where("last_seen", "<", cutoff).delete()
        total = await self.db.table("threat_hosts").count()
        added = 0
        if total < MAX_HOSTS:
            hosts = hosts[: MAX_HOSTS - total]
            for i in range(0, len(hosts), UPSERT_ROWS):
                rows = [{"host": h, "first_seen": now, "last_seen": now} for h in hosts[i:i + UPSERT_ROWS]]
                await self.db.table("threat_hosts").upsert(rows, unique_by="host", update_columns=["last_seen"])
            added = len(hosts)
        await self._state(last_run_at=now, last_success_at=now, last_error=None, last_added=added)
        return {"hosts": added, "total_before": total}


# ------------------------------------------------------------------ service


class ContentListService:
    def __init__(self, db: Database, clock: Clock, signer: Any) -> None:
        self.db, self.clock, self.signer = db, clock, signer  # signer: CommandService (holds the action key)

    # ---- admin

    async def overview(self, *, feed_configured: bool) -> dict[str, Any]:
        lists = list(await self.db.table("content_lists").select(
            "id", "name", "version", "status", "size", "chunk_count", "rule_count", "created_by", "created_at", "published_at")
            .order_by("version", "desc").limit(10).get())
        feed = await self.db.table("threat_feed_state").where("id", "urlhaus").first()
        return {
            "lists": lists,
            "threat": {"host_count": await self.db.table("threat_hosts").count(), "configured": feed_configured,
                       "last_run_at": feed and feed["last_run_at"], "last_success_at": feed and feed["last_success_at"],
                       "last_error": feed and feed["last_error"]},
        }

    async def create(self, name: str, body: Any, *, actor_id: str, request_id: str) -> dict[str, Any]:
        if name not in LIST_NAMES:
            raise not_found()
        if not isinstance(body, dict) or set(body) != {"size", "chunk_count", "rule_count"}:
            raise schema_error("body must contain size, chunk_count and rule_count")
        size, chunks, rules = body["size"], body["chunk_count"], body["rule_count"]
        if type(size) is not int or not 2 <= size <= MAX_LIST_BYTES:
            raise schema_error(f"size must be 2..{MAX_LIST_BYTES} bytes")
        if type(chunks) is not int or chunks != -(-size // CHUNK_BYTES):
            raise schema_error(f"chunk_count must be ceil(size / {CHUNK_BYTES})")
        if type(rules) is not int or not 1 <= rules <= MAX_RULES:
            raise schema_error(f"rule_count must be 1..{MAX_RULES}")
        latest = await self.db.table("content_lists").select("version").where("name", name).order_by("version", "desc").first()
        version = (latest["version"] if latest else 0) + 1
        list_id = new_id()
        now = self.clock.now()
        # Only one draft at a time: abandon earlier unpublished uploads.
        drafts = [r["id"] for r in await self.db.table("content_lists").select("id").where("name", name).where("status", "draft").get()]
        async with self.db.atomic():
            for d in drafts:
                await self.db.table("content_list_chunks").where("list_id", d).delete()
                await self.db.table("content_lists").where("id", d).delete()
            await self.db.insert("content_lists", {
                "id": list_id, "name": name, "version": version, "status": "draft", "size": size, "chunk_count": chunks,
                "rule_count": rules, "created_by": actor_id, "created_at": now, "published_at": None, "manifest_json": None,
            })
            await audit.record(self.db, actor_type="human", actor_id=actor_id, action="content_list.create", target_id=list_id,
                               outcome="success", request_id=request_id, created_at=now)
        return {"id": list_id, "name": name, "version": version, "chunk_bytes": CHUNK_BYTES}

    async def _draft(self, list_id: str) -> dict[str, Any]:
        row = await self.db.table("content_lists").where("id", list_id).first()
        if row is None:
            raise not_found()
        if row["status"] != "draft":
            raise ApiError(409, "not_a_draft", "this version is already published")
        return row

    async def put_chunk(self, list_id: str, idx: int, body: Any) -> dict[str, Any]:
        row = await self._draft(list_id)
        if not 0 <= idx < row["chunk_count"]:
            raise schema_error("chunk index out of range")
        if not isinstance(body, dict) or set(body) != {"data"} or not isinstance(body["data"], str):
            raise schema_error("body must be {\"data\": base64}")
        try:
            raw = base64.b64decode(body["data"], validate=True)
        except (binascii.Error, ValueError):
            raise schema_error("data must be base64") from None
        last = idx == row["chunk_count"] - 1
        expected = row["size"] - CHUNK_BYTES * idx if last else CHUNK_BYTES
        if len(raw) != expected:
            raise schema_error(f"chunk {idx} must be {expected} bytes")
        digest = hashlib.sha256(raw).hexdigest()
        await self.db.table("content_list_chunks").upsert(
            [{"list_id": list_id, "idx": idx, "size": len(raw), "sha256": digest, "data": body["data"]}], unique_by=["list_id", "idx"])
        return {"idx": idx, "sha256": digest}

    async def publish(self, list_id: str, *, actor_id: str, request_id: str) -> dict[str, Any]:
        row = await self._draft(list_id)
        chunks = list(await self.db.table("content_list_chunks").select("idx", "size", "sha256").where("list_id", list_id).order_by("idx").get())
        if [c["idx"] for c in chunks] != list(range(row["chunk_count"])) or sum(c["size"] for c in chunks) != row["size"]:
            raise ApiError(409, "incomplete_upload", "not every chunk has been uploaded")
        now = self.clock.now()
        manifest = self.signer.sign_list({
            "v": 1, "type": "hachiman.list", "deployment_id": self.signer.deployment_id, "id": list_id, "name": row["name"],
            "version": row["version"], "size": row["size"], "rule_count": row["rule_count"],
            "chunks": [{"sha256": c["sha256"], "size": c["size"]} for c in chunks], "issued_at": now,
        })
        older = list(await self.db.table("content_lists").select("id", "version").where("name", row["name"])
                     .where("status", "published").order_by("version", "desc").get())
        async with self.db.atomic():
            await self.db.table("content_lists").where("id", list_id).update(
                {"status": "published", "published_at": now, "manifest_json": json.dumps(manifest, separators=(",", ":"))})
            for i, o in enumerate(older):
                await self.db.table("content_lists").where("id", o["id"]).update({"status": "superseded"})
                if i >= KEEP_VERSIONS - 1:
                    await self.db.table("content_list_chunks").where("list_id", o["id"]).delete()
            await audit.record(self.db, actor_type="human", actor_id=actor_id, action="content_list.publish", target_id=list_id,
                               outcome="success", request_id=request_id, created_at=now)
        return {"id": list_id, "version": row["version"], "published_at": now}

    # ---- device

    async def device_index(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for name in sorted(LIST_NAMES):
            row = await self.db.table("content_lists").select("version", "manifest_json").where("name", name).where("status", "published").first()
            out[name] = {"version": row["version"], "manifest": json.loads(row["manifest_json"])} if row else None
        feed = await self.db.table("threat_feed_state").select("last_success_at").where("id", "urlhaus").first()
        out["threat"] = {"host_count": await self.db.table("threat_hosts").count(), "updated_at": feed and feed["last_success_at"]}
        return out

    async def device_chunk(self, list_id: str, idx: int) -> dict[str, Any]:
        row = await self.db.table("content_lists").select("status").where("id", list_id).first()
        if row is None or row["status"] == "draft":
            raise not_found()
        chunk = await self.db.table("content_list_chunks").select("data").where("list_id", list_id).where("idx", idx).first()
        if chunk is None:
            raise not_found()
        return {"data": chunk["data"]}

    async def threat_page(self, device_id: str, after: str | None) -> dict[str, Any]:
        after = after or ""
        if after and not HOST_RE.match(after):
            raise schema_error("after must be a hostname")
        rows = list(await self.db.table("threat_hosts").select("host").where("host", ">", after).order_by("host").limit(PAGE_HOSTS + 1).get())
        hosts = [r["host"] for r in rows[:PAGE_HOSTS]]
        now = self.clock.now_dt()
        return self.signer.sign_list({
            "v": 1, "type": "hachiman.threat_page", "deployment_id": self.signer.deployment_id, "device_id": device_id,
            "after": after, "hosts": hosts, "next": hosts[-1] if len(rows) > PAGE_HOSTS else None,
            "issued_at": fmt(now), "not_after": fmt(now + PAGE_TTL),
        })
