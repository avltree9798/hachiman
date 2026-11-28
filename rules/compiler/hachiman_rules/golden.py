"""Golden vector compilation and execution (REQ-DET-003)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .compiler import canonical_json, compile_rule_document
from .evaluator import RuleEngine

GOLDEN_DIR = Path(__file__).resolve().parent.parent.parent / "fixtures" / "golden"
SOURCE = GOLDEN_DIR / "vectors.source.json"
COMPILED = GOLDEN_DIR / "compiled.json"


def build_compiled(source: dict[str, Any]) -> dict[str, Any]:
    defaults = source["defaults"]
    vectors = []
    for v in source["vectors"]:
        if len(v["inputs"]) != len(v["expected"]):
            raise ValueError(f"{v['name']}: inputs/expected length mismatch")
        rule = compile_rule_document({**defaults, **v["rule"]}, allow_fixture_digests=v.get("allow_fixture_digests", False))
        out = {"name": v["name"], "rule": rule, "inputs": v["inputs"], "expected": v["expected"]}
        if "capabilities" in v:
            out["capabilities"] = sorted(v["capabilities"])
        if "iocs" in v:
            out["iocs"] = {k: sorted(vals) for k, vals in v["iocs"].items()}
        vectors.append(out)
    return {"format_version": 1, "vectors": vectors}


def compiled_bytes(source: dict[str, Any]) -> bytes:
    # Canonical JSON keeps the artefact byte-stable for the up-to-date check.
    return canonical_json(build_compiled(source)) + b"\n"


def run_vector(vector: dict[str, Any]) -> list[dict[str, Any]]:
    caps = set(vector["capabilities"]) if "capabilities" in vector else None
    iocs = {k: set(v) for k, v in vector.get("iocs", {}).items()}
    engine = RuleEngine(vector["rule"], capabilities=caps, iocs=iocs)
    return [{"result": r, "evidence": e} for r, e in (engine.process(i) for i in vector["inputs"])]


def load_source() -> dict[str, Any]:
    return json.loads(SOURCE.read_text(encoding="utf-8"))


RULES_DIR = GOLDEN_DIR.parent.parent
CATALOG_SOURCE = GOLDEN_DIR.parent / "catalog.source.json"
CATALOG_COMPILED = GOLDEN_DIR / "catalog.json"
BUNDLE = RULES_DIR / "dist" / "endpoint-rules.json"
ENDPOINT_DIRS = ("macos", "ios", "shared")


def compile_endpoint_rules() -> dict[str, dict[str, Any]]:
    from .compiler import compile_rule_source

    rules: dict[str, dict[str, Any]] = {}
    for d in ENDPOINT_DIRS:
        for p in sorted((RULES_DIR / d).glob("*.yaml")):
            rule = compile_rule_source(p.read_bytes())
            if rule["id"] != p.stem:
                raise ValueError(f"{p}: file name must equal rule id")
            if rule["id"] in rules:
                raise ValueError(f"duplicate rule id {rule['id']}")
            rules[rule["id"]] = rule
    return rules


def bundle_bytes() -> bytes:
    rules = compile_endpoint_rules()
    return canonical_json({"format": "hachiman.rulebundle.v1", "rules": [rules[k] for k in sorted(rules)]}) + b"\n"


def build_catalog() -> dict[str, Any]:
    rules = compile_endpoint_rules()
    src = json.loads(CATALOG_SOURCE.read_text(encoding="utf-8"))
    vectors = []
    for i, fx in enumerate(src["fixtures"]):
        if len(fx["inputs"]) != len(fx["expected"]):
            raise ValueError(f"fixture {i}: inputs/expected mismatch")
        # A plain result means single-event evidence; correlation rules spell out
        # {"result": "match", "evidence": [event IDs]} explicitly.
        expected = [
            dict(r) if isinstance(r, dict) else {"result": r, "evidence": [inp["event"]["event_id"]] if r == "match" else []}
            for inp, r in zip(fx["inputs"], fx["expected"], strict=True)
        ]
        vectors.append(
            {
                "name": f"{fx['rule']}#{i}",
                "rule": rules[fx["rule"]],
                "capabilities": sorted(fx["capabilities"]),
                "iocs": {k: sorted(v) for k, v in src["iocs"].items()},
                "inputs": fx["inputs"],
                "expected": expected,
            }
        )
    return {"format_version": 1, "vectors": vectors}


def catalog_bytes() -> bytes:
    return canonical_json(build_catalog()) + b"\n"
