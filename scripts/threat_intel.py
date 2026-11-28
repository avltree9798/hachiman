#!/usr/bin/env python3
"""Builds, signs and publishes the Hachiman threat-data channel (REQ-UPD-001).

Sources (CC0, abuse.ch, free Auth-Key required): URLhaus URLs added in the last
30 days that are still online, and ThreatFox domain/URL indicators from the last
7 days with confidence >= 75. Hosts that are popular (Tranco top 10k) or shared by
many users are dropped so a single bad upload can't block a whole service.

Signing follows scripts/sign_policy.py: an offline root key signs the operational
key once (epoch transition); the operational key signs each daily manifest. The
Worker never holds these keys, and devices verify independently of transport.

  threat_intel.py init --repo OWNER/NAME          # creates keys + the app's trust anchor
  ABUSECH_AUTH_KEY=... threat_intel.py publish   # fetch, build, sign, upload to the "intel" release
  ABUSECH_AUTH_KEY=... threat_intel.py build --out pack.json
"""

from __future__ import annotations

import argparse
import base64
import csv
import io
import json
import os
import re
import subprocess
import sys
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO / "cloud" / "src"))

CHANNEL, SCOPE = "public-intel", "public"
ROOT_ID, OP_ID = "intel-root-1", "intel-op-1"
RELEASE_TAG = "intel"
TRUST_FILE = REPO / "endpoint" / "Apps" / "Config" / "intel-trust.json"
MAX_DOMAINS = 50_000  # two Safari rules each; Safari allows 150,000 per blocker
PACK_DAYS = 14
TRANCO_TOP = 10_000
URLHAUS = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"
THREATFOX = "https://threatfox-api.abuse.ch/api/v1/"
TRANCO = "https://tranco-list.eu/top-1m.csv.zip"
MAX_DOWNLOAD = 64 << 20
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


# ------------------------------------------------------------------ parsing (pure)


def canonical_host(raw: str) -> str | None:
    """Same rules as URLCanonicaliser.isCanonicalHostname: lowercase LDH, at least two
    labels, not a dotted IPv4. Returns None for anything else."""
    h = raw.strip().lower().rstrip(".")
    if not 1 <= len(h) <= 253 or not h.isascii():
        return None
    labels = h.split(".")
    if len(labels) < 2 or not all(LABEL.match(l) for l in labels) or all(l.isdigit() for l in labels):
        return None
    return h


def host_of_url(url: str) -> str | None:
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.hostname.startswith("["):
        return None
    return canonical_host(parts.hostname)


def parse_urlhaus_csv(text: str) -> list[str]:
    """URLhaus CSV export: '#' comments, then quoted rows whose fields include the URL
    and its status. Only URLs still online are used."""
    out: list[str] = []
    rows = csv.reader(line for line in io.StringIO(text) if not line.startswith("#"))
    for row in rows:
        url = next((f for f in row if f.startswith(("http://", "https://"))), None)
        if url and "online" in row:
            h = host_of_url(url)
            if h:
                out.append(h)
    return out


def parse_threatfox(obj: object, min_confidence: int = 75) -> list[str]:
    if not isinstance(obj, dict) or obj.get("query_status") != "ok" or not isinstance(obj.get("data"), list):
        raise ValueError("unexpected ThreatFox response")
    out: list[str] = []
    for ioc in obj["data"]:
        if not isinstance(ioc, dict) or not isinstance(ioc.get("ioc"), str):
            continue
        conf = ioc.get("confidence_level")
        if not isinstance(conf, int) or conf < min_confidence:
            continue
        h = canonical_host(ioc["ioc"]) if ioc.get("ioc_type") == "domain" else host_of_url(ioc["ioc"]) if ioc.get("ioc_type") == "url" else None
        if h:
            out.append(h)
    return out


def parse_tranco(zip_bytes: bytes, top: int = TRANCO_TOP) -> set[str]:
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as z:
        name = z.namelist()[0]
        out: set[str] = set()
        for line in io.TextIOWrapper(z.open(name), encoding="utf-8"):
            rank, _, domain = line.strip().partition(",")
            if not rank.isdigit() or int(rank) > top:
                break
            if d := canonical_host(domain):
                out.add(d)
    return out


def read_list(path: Path) -> set[str]:
    return {l.strip() for l in path.read_text().splitlines() if l.strip() and not l.startswith("#")}


def parents(host: str) -> list[str]:
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]  # host itself and each parent with >= 2 labels


def filter_domains(candidates: list[str], *, popular: set[str], shared: set[str], tenants: set[str], limit: int = MAX_DOMAINS) -> list[str]:
    """Keeps first-seen order (callers pass higher-confidence sources first), drops
    hosts whose block would also hit a popular or shared service, and caps the size."""
    protected = shared | {p for s in shared for p in parents(s)}
    out: list[str] = []
    seen: set[str] = set()
    for h in candidates:
        if h in seen:
            continue
        seen.add(h)
        chain = parents(h)
        if h in protected or h in tenants:
            continue
        tenant = next((p for p in chain[1:] if p in tenants), None)
        if tenant is None and any(p in popular for p in chain):
            continue
        if tenant is not None and any(p in popular for p in chain[: chain.index(tenant)]):
            continue
        out.append(h)
        if len(out) >= limit:
            break
    return sorted(out)


def build_pack(domains: list[str], *, now: datetime, sources: str) -> bytes:
    pack = {
        "format": "hachiman.iocpack.v1",
        "sets": {
            "malicious-domains": {
                "type": "domain", "entries": domains, "revoked": [], "confidence": "medium", "licence": "CC0-1.0",
                "provenance": f"abuse.ch {sources}, {now.strftime('%Y-%m-%d')}",
                "expires_at": (now + timedelta(days=PACK_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
        },
    }
    return json.dumps(pack, sort_keys=True, separators=(",", ":")).encode()


# ------------------------------------------------------------------ network


def _get(url: str, *, data: bytes | None = None, headers: dict[str, str] | None = None) -> bytes:
    req = urllib.request.Request(url, data=data, headers={"User-Agent": "hachiman-intel/1", **(headers or {})})
    with urllib.request.urlopen(req, timeout=120) as r:  # noqa: S310 (fixed https URLs)
        body = r.read(MAX_DOWNLOAD + 1)
    if len(body) > MAX_DOWNLOAD:
        raise SystemExit(f"{urlsplit(url).hostname}: response too large")
    return body


def fetch_candidates(auth_key: str) -> tuple[list[str], str]:
    tf = parse_threatfox(json.loads(_get(THREATFOX, data=json.dumps({"query": "get_iocs", "days": 7}).encode(),
                                         headers={"Auth-Key": auth_key, "Content-Type": "application/json"})))
    raw = _get(URLHAUS.format(key=auth_key))
    if raw[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            raw = z.read(z.namelist()[0])
    uh = parse_urlhaus_csv(raw.decode("utf-8", "replace"))
    print(f"ThreatFox: {len(tf)} hosts, URLhaus online: {len(uh)} hosts")
    return tf + uh, "ThreatFox + URLhaus"


def build(auth_key: str, now: datetime) -> bytes:
    candidates, sources = fetch_candidates(auth_key)
    popular = parse_tranco(_get(TRANCO))
    domains = filter_domains(candidates, popular=popular, shared=read_list(REPO / "rules/intel/shared-hosts.txt"),
                             tenants=read_list(REPO / "rules/intel/tenant-platforms.txt"))
    if len(domains) < 50:
        raise SystemExit(f"only {len(domains)} domains after filtering; refusing to publish a suspiciously small pack")
    print(f"pack: {len(domains)} domains")
    return build_pack(domains, now=now, sources=sources)


# ------------------------------------------------------------------ signing state


def state_dir() -> Path:
    return Path(os.environ.get("HACHIMAN_INTEL_DIR", Path.home() / ".hachiman-signing" / "intel"))


def write_secret(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def init(repo: str, d: Path) -> dict:
    from sign_policy import load_signer
    if not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+", repo):
        raise SystemExit("--repo must be OWNER/NAME")
    if (d / "root.key").exists() or (d / "op.key").exists():
        raise SystemExit(f"{d} already has keys; refusing to overwrite them")
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    for name in ("root.key", "op.key"):
        write_secret(d / name, base64.b64encode(os.urandom(32)))
    root = load_signer(d / "root.key", ROOT_ID)
    trust = {"channel": CHANNEL, "scope": SCOPE, "root_keys": {ROOT_ID: root.public_b64},
             "base_url": f"https://github.com/{repo}/releases/download/{RELEASE_TAG}/"}
    return trust


def next_records(d: Path, content: bytes, now: datetime) -> list[bytes]:
    """Signs the next manifest (and, first time, the genesis transition). Appends to
    the local history, which is the complete public record and is never rewritten."""
    from sign_policy import sign_manifest, sign_transition
    chain_file, history_file = d / "chain.json", d / "history.jsonl"
    chain = json.loads(chain_file.read_text()) if chain_file.exists() else {"epoch": 1, "sequence": 0, "digest": None}
    seq = chain["sequence"] + 1
    m = sign_manifest(d / "op.key", OP_ID, channel=CHANNEL, scope=SCOPE, epoch=chain["epoch"], sequence=seq,
                      predecessor=chain["digest"], content=content, days_valid=PACK_DAYS, min_agent_version="1.0.0",
                      now=now.strftime("%Y-%m-%dT%H:%M:%SZ"))
    new = [m.envelope]
    if seq == 1:
        t = sign_transition(d / "root.key", ROOT_ID, d / "op.key", OP_ID, channel=CHANNEL, scope=SCOPE, previous_epoch=0, epoch=1,
                            revoked=[], initial_manifest_digest=m.digest)
        new = [t.envelope, m.envelope]
    with open(history_file, "ab") as f:
        for rec in new:
            f.write(rec + b"\n")
    tmp = chain_file.with_suffix(".tmp")
    tmp.write_text(json.dumps({"epoch": chain["epoch"], "sequence": seq, "digest": m.digest}))
    os.replace(tmp, chain_file)
    return new


def publish(auth_key: str, d: Path) -> None:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    content = build(auth_key, now)
    next_records(d, content, now)
    out = d / "out"
    out.mkdir(exist_ok=True)
    (out / "iocs.json").write_bytes(content)
    (out / "history.jsonl").write_bytes((d / "history.jsonl").read_bytes())
    if subprocess.run(["gh", "release", "view", RELEASE_TAG], capture_output=True).returncode != 0:
        subprocess.run(["gh", "release", "create", RELEASE_TAG, "--title", "Threat data", "--latest=false",
                        "--notes", "Signed threat data for Hachiman. Updated automatically; verified on device, not by download."], check=True)
    subprocess.run(["gh", "release", "upload", RELEASE_TAG, str(out / "history.jsonl"), str(out / "iocs.json"), "--clobber"], check=True)
    print("published")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init").add_argument("--repo", required=True)
    sub.add_parser("publish")
    sub.add_parser("build").add_argument("--out", required=True)
    args = ap.parse_args()
    if args.cmd == "init":
        trust = init(args.repo, state_dir())
        TRUST_FILE.write_text(json.dumps(trust, indent=2, sort_keys=True) + "\n")
        print(f"keys in {state_dir()} (0600). Wrote {TRUST_FILE.relative_to(REPO)}; rebuild the iPhone app.")
        print("Back up root.key somewhere offline; it is only needed again to rotate the operational key.")
        return
    key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    if not key:
        raise SystemExit("set ABUSECH_AUTH_KEY (scripts/publish-threat-data.sh reads it from your keychain)")
    if args.cmd == "build":
        Path(args.out).write_bytes(build(key, datetime.now(timezone.utc).replace(microsecond=0)))
    else:
        publish(key, state_dir())


if __name__ == "__main__":
    main()
