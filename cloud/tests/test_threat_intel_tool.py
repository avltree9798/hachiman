import importlib.util
import io
import json
import os
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from services.policy_chain import ChainState, activate, apply_record

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("threat_intel", ROOT / "scripts" / "threat_intel.py")
ti = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ti)
NOW = datetime(2026, 11, 28, 12, 0, 0, tzinfo=timezone.utc)


@pytest.mark.parametrize("raw,want", [
    ("Evil.Example.", "evil.example"), ("xn--bcher-kva.example", "xn--bcher-kva.example"),
    ("192.168.1.1", None), ("localhost", None), ("bad_label.example", None), ("-x.example", None), ("ünï.example", None),
])
def test_canonical_host(raw, want):
    assert ti.canonical_host(raw) == want


def test_urlhaus_keeps_online_hosts_only_and_drops_ips():
    csv_text = (
        "# URLhaus export\n# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n"
        '"1","2026-11-27 10:00:00","http://bad.example/x.exe","online","2026-11-27 10:00:00","malware_download","exe","https://urlhaus.abuse.ch/url/1/","r"\n'
        '"2","2026-11-27 10:00:00","http://gone.example/x.exe","offline","","malware_download","","https://urlhaus.abuse.ch/url/2/","r"\n'
        '"3","2026-11-27 10:00:00","http://1.2.3.4:8080/i","online","","malware_download","","https://urlhaus.abuse.ch/url/3/","r"\n'
    )
    assert ti.parse_urlhaus_csv(csv_text) == ["bad.example"]


def test_threatfox_confidence_and_types():
    obj = {"query_status": "ok", "data": [
        {"ioc": "c2.example", "ioc_type": "domain", "confidence_level": 100},
        {"ioc": "https://drop.example/a", "ioc_type": "url", "confidence_level": 80},
        {"ioc": "weak.example", "ioc_type": "domain", "confidence_level": 50},
        {"ioc": "5.6.7.8:443", "ioc_type": "ip:port", "confidence_level": 100},
    ]}
    assert ti.parse_threatfox(obj) == ["c2.example", "drop.example"]
    with pytest.raises(ValueError):
        ti.parse_threatfox({"query_status": "unknown_auth_key"})


def test_filter_protects_popular_and_shared_services_but_keeps_tenants():
    popular = {"google.com", "000webhostapp.com", "githubusercontent.com", "compromised-news.example"}
    out = ti.filter_domains(
        ["drive.google.com", "raw.githubusercontent.com", "github.com", "evil.000webhostapp.com", "000webhostapp.com",
         "compromised-news.example", "www.compromised-news.example", "phish.example", "phish.example"],
        popular=popular, shared={"raw.githubusercontent.com", "github.com"}, tenants={"000webhostapp.com"})
    assert out == ["evil.000webhostapp.com", "phish.example"]


def test_filter_caps_size_keeping_earlier_sources():
    out = ti.filter_domains([f"d{i}.example" for i in range(10)], popular=set(), shared=set(), tenants=set(), limit=3)
    assert out == ["d0.example", "d1.example", "d2.example"]


def test_tranco_top_n():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("top-1m.csv", "1,google.com\n2,cloudflare.com\n3,example.org\n")
    assert ti.parse_tranco(buf.getvalue(), top=2) == {"google.com", "cloudflare.com"}


def test_pack_matches_the_device_schema():
    pack = json.loads(ti.build_pack(["a.example", "b.example"], now=NOW, sources="ThreatFox"))
    assert pack["format"] == "hachiman.iocpack.v1"
    s = pack["sets"]["malicious-domains"]
    assert set(s) == {"type", "entries", "revoked", "provenance", "licence", "confidence", "expires_at"}
    assert s["expires_at"] == "2026-12-12T12:00:00Z" and s["licence"] == "CC0-1.0"


def test_init_then_two_publishes_verify_as_a_chain(tmp_path):
    d = tmp_path / "intel"
    trust = ti.init("owner/repo", d)
    assert oct(os.stat(d / "root.key").st_mode & 0o777) == "0o600"
    assert trust["base_url"] == "https://github.com/owner/repo/releases/download/intel/"
    with pytest.raises(SystemExit, match="already has keys"):
        ti.init("owner/repo", d)

    c1 = ti.build_pack(["one.example"], now=NOW, sources="t")
    c2 = ti.build_pack(["two.example"], now=NOW, sources="t")
    ti.next_records(d, c1, NOW)
    ti.next_records(d, c2, NOW)
    lines = (d / "history.jsonl").read_bytes().splitlines()
    assert len(lines) == 3  # transition, manifest 1, manifest 2

    state = ChainState.initial(channel=ti.CHANNEL, scope=ti.SCOPE, root_public_keys=trust["root_keys"])
    for rec in lines:
        state = apply_record(state, rec)
    assert activate(state, lines[-1], c2, now="2026-11-29T00:00:00Z", agent_version="1.0.0")


def test_trust_file_in_repo_holds_no_private_material():
    trust = json.loads((ROOT / "endpoint/Apps/Config/intel-trust.json").read_text())
    assert set(trust) == {"base_url", "channel", "root_keys", "scope"}
    assert all(len(__import__("base64").b64decode(v)) == 32 for v in trust["root_keys"].values())
