"""Known-exploited vulnerabilities in installed software.

Each Mac's app list comes from the collect_software action (requested daily by the
cron job, or by an admin). For macOS itself and a curated set of widely deployed
Mac apps, the console asks the NVD (services.nvd.nist.gov) which CVEs on CISA's
Known Exploited Vulnerabilities list affect that exact version
(virtualMatchString + hasKev), caches the answer for a day, and shows each Mac's
exposure. Only product names and versions are sent to NVD, never device data.
NVD allows about 5 requests per 30 s without a key, so lookups are spread out.
"""

from __future__ import annotations

import json
import re
from datetime import timedelta
from typing import Any, Awaitable, Callable
from urllib.parse import quote

from common import Clock, fmt, is_uuid, not_found
from db import Database

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev&virtualMatchString="
CACHE = timedelta(hours=24)
LOOKUPS_PER_TICK = 2  # NVD: ~5 requests / 30 s without a key; also keeps each cron run light
REQUESTS_PER_TICK = 10
REQUEST_EVERY = timedelta(hours=24)
MAX_APPS = 600
UPSERT_ROWS = 20  # 5 columns x 20 = 100 bound parameters

# bundle ID -> NVD CPE (part, vendor, product). Kept to widely deployed apps whose CPE naming is stable.
PRODUCTS: dict[str, tuple[str, str, str]] = {
    "com.google.Chrome": ("a", "google", "chrome"),
    "org.mozilla.firefox": ("a", "mozilla", "firefox"),
    "org.mozilla.thunderbird": ("a", "mozilla", "thunderbird"),
    "com.microsoft.edgemac": ("a", "microsoft", "edge_chromium"),
    "com.brave.Browser": ("a", "brave", "brave"),
    "com.apple.Safari": ("a", "apple", "safari"),
    "us.zoom.xos": ("a", "zoom", "meetings"),
    "com.tinyspeck.slackmacgap": ("a", "slack", "slack"),
    "com.microsoft.VSCode": ("a", "microsoft", "visual_studio_code"),
    "com.docker.docker": ("a", "docker", "desktop"),
    "org.videolan.vlc": ("a", "videolan", "vlc_media_player"),
    "com.adobe.Reader": ("a", "adobe", "acrobat_reader_dc"),
    "com.adobe.Acrobat.Pro": ("a", "adobe", "acrobat_dc"),
    "com.cisco.anyconnect.gui": ("a", "cisco", "anyconnect_secure_mobility_client"),
    "com.citrix.receiver.icaviewer.mac": ("a", "citrix", "workspace"),
    "com.vmware.fusion": ("a", "vmware", "fusion"),
    "com.parallels.desktop.console": ("a", "parallels", "parallels_desktop"),
}
VERSION_RE = re.compile(r"\d+(\.\d+){0,3}")

Get = Callable[[str, dict[str, str]], Awaitable[Any]]


def clean_version(v: Any) -> str | None:
    m = VERSION_RE.match(str(v).strip()) if v is not None else None
    return m.group(0) if m else None


def cpe(part: str, vendor: str, product: str, version: str) -> str:
    return f"cpe:2.3:{part}:{vendor}:{product}:{version}:*:*:*:*:*:*:*"


def macos_cpe(os_version: Any) -> str | None:
    v = clean_version(str(os_version or "").replace("macOS", "").strip())
    return cpe("o", "apple", "macos", v) if v else None


def decode_apps(output: Any) -> list[dict[str, str | None]]:
    """The collect_software output: a string table plus rows of indexes (-1 = none)."""
    if not isinstance(output, dict) or not isinstance(output.get("strings"), list) or not isinstance(output.get("apps"), list):
        return []
    strings = [s if isinstance(s, str) else None for s in output["strings"]]

    def at(i: Any) -> str | None:
        return strings[i] if isinstance(i, int) and 0 <= i < len(strings) else None

    out = []
    for r in output["apps"][:MAX_APPS]:
        if isinstance(r, list) and len(r) >= 3 and at(r[1]):
            out.append({"name": (at(r[0]) or "")[:128], "bundle_id": at(r[1])[:255], "version": (at(r[2]) or "")[:64] or None})
    return out


def parse_nvd(obj: Any) -> list[dict[str, Any]]:
    if not isinstance(obj, dict) or not isinstance(obj.get("vulnerabilities"), list):
        raise ValueError("unexpected NVD response")
    out = []
    for v in obj["vulnerabilities"][:200]:
        c = v.get("cve") if isinstance(v, dict) else None
        if not isinstance(c, dict) or not re.fullmatch(r"CVE-\d{4}-\d{4,7}", str(c.get("id", ""))):
            continue
        out.append({"id": c["id"], "name": str(c.get("cisaVulnerabilityName") or "")[:160], "added": str(c.get("cisaExploitAdd") or "")[:10],
                    "due": str(c.get("cisaActionDue") or "")[:10]})
    return out


class VulnerabilityService:
    def __init__(self, db: Database, clock: Clock, *, get: Get | None = None) -> None:
        self.db, self.clock, self.get = db, clock, get

    async def save_inventory(self, device_id: str, output: Any) -> int:
        apps = decode_apps(output)
        now = self.clock.now()
        await self.db.table("device_software").where("device_id", device_id).delete()
        seen: set[str] = set()
        rows = []
        for a in apps:
            if a["bundle_id"] in seen:
                continue
            seen.add(a["bundle_id"])
            rows.append({"device_id": device_id, "bundle_id": a["bundle_id"], "name": a["name"], "version": a["version"], "updated_at": now})
        for i in range(0, len(rows), UPSERT_ROWS):
            await self.db.table("device_software").upsert(rows[i:i + UPSERT_ROWS], unique_by=["device_id", "bundle_id"])
        return len(rows)

    async def request_inventories(self, commands: Any) -> dict[str, int]:
        """Cron: ask Macs for a fresh app list once a day (signed collect_software, bounded per tick)."""
        macs = list(await self.db.table("devices").select("id").where("platform", "macos").where("status", "active")
                    .order_by("last_seen_at", "desc").limit(90).get())
        if not macs:
            return {"requested": 0}
        recent = {r["device_id"]: r["requested_at"] for r in await self.db.table("software_requests")
                  .where_in("device_id", [m["id"] for m in macs]).get()}
        cutoff = fmt(self.clock.now_dt() - REQUEST_EVERY)
        due = [m["id"] for m in macs if recent.get(m["id"], "") < cutoff][:REQUESTS_PER_TICK]
        for d in due:
            await commands.issue_automated(d, "collect_software", {}, reason="daily software inventory (vulnerability check)",
                                           request_id=f"vuln-{d[:8]}")
            await self.db.table("software_requests").upsert([{"device_id": d, "requested_at": self.clock.now()}], unique_by="device_id")
        return {"requested": len(due)}

    async def wanted_cpes(self) -> list[str]:
        out: set[str] = set()
        for row in await self.db.table("device_software").select("bundle_id", "version").where_in("bundle_id", list(PRODUCTS)).limit(5000).get():
            v = clean_version(row["version"])
            if v:
                out.add(cpe(*PRODUCTS[row["bundle_id"]], v))
        for d in await self.db.table("devices").select("os_version").where("platform", "macos").where("status", "active").limit(500).get():
            if c := macos_cpe(d["os_version"]):
                out.add(c)
        return sorted(out)

    async def refresh(self) -> dict[str, Any]:
        """Cron: look up product versions not checked in the last day (a few per tick, within NVD's rate limit)."""
        if self.get is None:
            return {"skipped": "not_configured"}
        wanted = await self.wanted_cpes()
        if not wanted:
            return {"looked_up": 0}
        known = {r["cpe"]: r["checked_at"] for r in await self.db.table("vuln_lookups").select("cpe", "checked_at").where_in("cpe", wanted[:90]).get()}
        cutoff = fmt(self.clock.now_dt() - CACHE)
        due = [c for c in wanted if known.get(c, "") < cutoff][:LOOKUPS_PER_TICK]
        done = 0
        for c in due:
            try:
                cves = parse_nvd(await self.get(NVD + quote(c, safe=":*"), {"user-agent": "Hachiman"}))
                row = {"cpe": c, "checked_at": self.clock.now(), "cves_json": json.dumps(cves, separators=(",", ":")), "last_error": None}
                done += 1
            except Exception as exc:
                # Retry in about an hour rather than a day (NVD rate limits and outages are temporary).
                retry = fmt(self.clock.now_dt() - CACHE + timedelta(hours=1))
                row = {"cpe": c, "checked_at": retry, "cves_json": "[]", "last_error": type(exc).__name__[:64]}
            await self.db.table("vuln_lookups").upsert([row], unique_by="cpe")
        return {"looked_up": done, "pending": max(0, len([c for c in wanted if known.get(c, "") < cutoff]) - len(due))}

    async def _lookups(self, cpes: list[str]) -> dict[str, dict[str, Any]]:
        if not cpes:
            return {}
        return {r["cpe"]: r for r in await self.db.table("vuln_lookups").where_in("cpe", cpes[:90]).get()}

    async def for_device(self, device_id: str) -> dict[str, Any]:
        if not is_uuid(device_id):
            raise not_found()
        dev = await self.db.table("devices").select("id", "platform", "os_version").where("id", device_id).first()
        if dev is None:
            raise not_found()
        apps = list(await self.db.table("device_software").select("bundle_id", "name", "version", "updated_at").where("device_id", device_id)
                    .where_in("bundle_id", list(PRODUCTS)).get())
        items = []
        for a in apps:
            v = clean_version(a["version"])
            if v:
                items.append({"product": a["name"] or a["bundle_id"], "bundle_id": a["bundle_id"], "version": a["version"], "cpe": cpe(*PRODUCTS[a["bundle_id"]], v)})
        if dev["platform"] == "macos" and (c := macos_cpe(dev["os_version"])):
            items.insert(0, {"product": "macOS", "bundle_id": None, "version": dev["os_version"], "cpe": c})
        found = await self._lookups([i["cpe"] for i in items])
        out = []
        for i in items:
            lk = found.get(i["cpe"])
            out.append({**i, "checked_at": lk and lk["checked_at"], "cves": json.loads(lk["cves_json"]) if lk else None,
                        "error": lk and lk["last_error"]})
        inv = await self.db.table("device_software").select("updated_at").where("device_id", device_id).order_by("updated_at", "desc").first()
        return {"items": out, "inventory_at": inv and inv["updated_at"], "exposed": sum(1 for o in out if o["cves"])}

    async def fleet(self) -> dict[str, Any]:
        rows = list(await self.db.table("vuln_lookups").select("cpe", "cves_json", "checked_at").limit(1000).get())
        bad = {r["cpe"]: json.loads(r["cves_json"]) for r in rows if r["cves_json"] != "[]"}
        products = []
        # Map each exposed CPE back to the Macs that run it.
        soft = list(await self.db.table("device_software").select("device_id", "bundle_id", "version", "name").where_in("bundle_id", list(PRODUCTS)).limit(5000).get())
        by_cpe: dict[str, dict[str, Any]] = {}
        for s in soft:
            v = clean_version(s["version"])
            if v and (c := cpe(*PRODUCTS[s["bundle_id"]], v)) in bad:
                e = by_cpe.setdefault(c, {"product": s["name"] or s["bundle_id"], "version": s["version"], "devices": set()})
                e["devices"].add(s["device_id"])
        for d in await self.db.table("devices").select("id", "os_version").where("platform", "macos").where("status", "active").limit(500).get():
            if (c := macos_cpe(d["os_version"])) in bad:
                by_cpe.setdefault(c, {"product": "macOS", "version": d["os_version"], "devices": set()})["devices"].add(d["id"])
        for c, e in by_cpe.items():
            products.append({"product": e["product"], "version": e["version"], "cpe": c, "device_count": len(e["devices"]),
                             "device_ids": sorted(e["devices"])[:50], "cves": bad[c]})
        products.sort(key=lambda p: (-p["device_count"], -len(p["cves"])))
        return {"items": products}
