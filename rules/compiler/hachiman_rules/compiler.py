"""Rule compiler: strict YAML -> validated canonical JSON AST (REQ-DET-001..006).

This is the only YAML compiler. It runs in CI and release tooling, never on a
device. Its output is the input contract for the Swift and Python evaluators.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from pathlib import Path
from typing import Any

from .strict_yaml import INT64_MAX, INT64_MIN, load_strict

SCHEMA_DIR = Path(__file__).resolve().parent.parent.parent / "schema"

PLATFORMS = {"macos", "ios"}
SCOPES = {"endpoint", "fleet"}
SEVERITIES = ["informational", "low", "medium", "high", "critical"]
CONFIDENCES = {"low", "medium", "high"}
ACTIONS = {"alert"}  # P0 is alert-only (REQ-DET-006, REQ-DET-014)
CAPABILITIES = {
    "process.exec",
    "process.fork",
    "process.exit",
    "process.hash_enrichment",
    "process.ancestry",
    "process.args",
    "file.create",
    "file.write",
    "file.open",
    "file.rename",
    "file.unlink",
    "persistence.btm",
    "security.xprotect",
    "security.gatekeeper",
    "security.tcc",
    "network.flow",
    "mobile.posture",
    "mobile.url_check",
    "health",
}

STRING_OPS = {"eq", "in", "prefix", "suffix", "contains"}
INT_OPS = {"eq", "in", "gt", "gte", "lt", "lte"}
BOOL_OPS = {"eq", "in"}
DIGEST_FIELDS = {"process.sha256": 64, "process.cdhash": 40, "target.sha256": 64}
IOC_FIELDS = {"process.sha256", "process.cdhash", "target.sha256", "url.hostname", "alert.ioc"}

MAX_PREDICATES = 512
MAX_DEPTH = 16
MAX_IN_VALUES = 10_000
MAX_CONTAINS = 256
MAX_STRING = 4096
MAX_TITLE = 200
MAX_TEXT = 4000
RULE_ID_RE = re.compile(r"[A-Z][A-Z0-9]{1,15}-[0-9]{3}\Z")
IOC_SET_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
ATTACK_RE = re.compile(r"T[0-9]{4}(\.[0-9]{3})?\Z")
HEX_RE = re.compile(r"[0-9a-f]+\Z")

REQUIRED_KEYS = {
    "schema_version",
    "id",
    "version",
    "platform",
    "scope",
    "title",
    "description",
    "severity",
    "severity_rationale",
    "confidence",
    "false_positives",
    "required_capabilities",
    "dedup_window_seconds",
    "action",
}
OPTIONAL_KEYS = {"match", "correlation", "fleet", "attack", "recommended_next_steps", "enabled_by_default"}


class RuleCompileError(ValueError):
    pass


def _load_registry(name: str) -> dict[str, str]:
    data = json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))
    return dict(data["fields"])


ENDPOINT_FIELDS = _load_registry("fields.json")
FLEET_FIELDS = _load_registry("fleet-fields.json")


def nfc(value: str) -> str:
    return unicodedata.normalize("NFC", value)


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
        "utf-8"
    )


def content_digest(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj)).hexdigest()


def compile_rule_source(source: str | bytes, *, allow_fixture_digests: bool = False) -> dict[str, Any]:
    try:
        document = load_strict(source)
    except ValueError as exc:
        raise RuleCompileError(str(exc)) from None
    return compile_rule_document(document, allow_fixture_digests=allow_fixture_digests)


def compile_rule_document(doc: Any, *, allow_fixture_digests: bool = False) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise RuleCompileError("rule must be a mapping")
    keys = set(doc)
    missing = REQUIRED_KEYS - keys
    if missing:
        raise RuleCompileError(f"missing keys: {sorted(missing)}")
    unknown = keys - REQUIRED_KEYS - OPTIONAL_KEYS
    if unknown:
        raise RuleCompileError(f"unknown keys: {sorted(unknown)}")

    if not _is_int(doc["schema_version"]) or doc["schema_version"] != 1:
        raise RuleCompileError("unsupported schema_version")
    rule_id = doc["id"]
    if not isinstance(rule_id, str) or not RULE_ID_RE.match(rule_id):
        raise RuleCompileError("invalid rule id")
    if not _is_int(doc["version"]) or not 1 <= doc["version"] <= 2**31 - 1:
        raise RuleCompileError("version must be a positive integer")

    platforms = doc["platform"]
    if isinstance(platforms, str):
        platforms = [platforms]
    if (
        not isinstance(platforms, list)
        or not platforms
        or not all(isinstance(p, str) and p in PLATFORMS for p in platforms)
    ):
        raise RuleCompileError("invalid platform")

    scope = doc["scope"]
    if scope not in SCOPES:
        raise RuleCompileError("invalid scope")
    if doc["severity"] not in SEVERITIES:
        raise RuleCompileError("invalid severity")
    if doc["confidence"] not in CONFIDENCES:
        raise RuleCompileError("invalid confidence")
    if doc["action"] not in ACTIONS:
        raise RuleCompileError("invalid action (P0 supports alert only)")
    window = doc["dedup_window_seconds"]
    if not _is_int(window) or not 60 <= window <= 86_400:
        raise RuleCompileError("dedup_window_seconds must be 60..86400")

    caps = doc["required_capabilities"]
    if not isinstance(caps, list) or not all(isinstance(c, str) and c in CAPABILITIES for c in caps):
        raise RuleCompileError("invalid required_capabilities")

    out: dict[str, Any] = {
        "schema_version": 1,
        "id": rule_id,
        "version": doc["version"],
        "platforms": sorted(set(platforms)),
        "scope": scope,
        "title": _text(doc["title"], MAX_TITLE, "title"),
        "description": _text(doc["description"], MAX_TEXT, "description"),
        "severity": doc["severity"],
        "severity_rationale": _text(doc["severity_rationale"], MAX_TEXT, "severity_rationale"),
        "confidence": doc["confidence"],
        "false_positives": _text_list(doc["false_positives"], "false_positives", allow_empty=False),
        "required_capabilities": sorted(set(caps)),
        "dedup_window_seconds": window,
        "action": "alert",
    }

    if "attack" in doc:
        attack = doc["attack"]
        if not isinstance(attack, list) or not all(isinstance(a, str) and ATTACK_RE.match(a) for a in attack):
            raise RuleCompileError("attack must be a list of ATT&CK technique IDs")
        out["attack"] = sorted(set(attack))
    if "recommended_next_steps" in doc:
        out["recommended_next_steps"] = _text_list(doc["recommended_next_steps"], "recommended_next_steps")
    if "enabled_by_default" in doc:
        if not isinstance(doc["enabled_by_default"], bool):
            raise RuleCompileError("enabled_by_default must be bool")
        out["enabled_by_default"] = doc["enabled_by_default"]

    counter = _Counter()
    ctx = _Ctx(allow_fixture_digests=allow_fixture_digests, counter=counter)
    if scope == "endpoint":
        if "fleet" in doc:
            raise RuleCompileError("endpoint rules cannot declare a fleet block")
        if "match" not in doc:
            raise RuleCompileError("endpoint rules require match")
        ctx.fields = ENDPOINT_FIELDS
        out["match"] = _predicate(doc["match"], ctx, 0)
        if "correlation" in doc:
            out["correlation"] = _correlation(doc["correlation"], ctx)
    else:
        if "match" in doc or "correlation" in doc:
            raise RuleCompileError("fleet rules use a fleet block, not match/correlation")
        if "fleet" not in doc:
            raise RuleCompileError("fleet rules require a fleet block")
        ctx.fields = FLEET_FIELDS
        out["fleet"] = _fleet(doc["fleet"], ctx)
    return out


class _Counter:
    def __init__(self) -> None:
        self.nodes = 0


class _Ctx:
    def __init__(self, *, allow_fixture_digests: bool, counter: _Counter) -> None:
        self.allow_fixture_digests = allow_fixture_digests
        self.counter = counter
        self.fields: dict[str, str] = {}
        self.in_ancestor = False


def _is_int(v: Any) -> bool:
    return type(v) is int


def _text(v: Any, limit: int, name: str) -> str:
    if not isinstance(v, str) or not v.strip() or len(v) > limit:
        raise RuleCompileError(f"{name} must be a non-empty string ≤ {limit} chars")
    return nfc(v)


def _text_list(v: Any, name: str, allow_empty: bool = True) -> list[str]:
    if not isinstance(v, list) or (not allow_empty and not v) or len(v) > 32:
        raise RuleCompileError(f"{name} must be a list")
    return [_text(item, 1000, name) for item in v]


def _predicate(node: Any, ctx: _Ctx, depth: int) -> dict[str, Any]:
    if depth > MAX_DEPTH:
        raise RuleCompileError("predicate depth limit exceeded")
    ctx.counter.nodes += 1
    if ctx.counter.nodes > MAX_PREDICATES:
        raise RuleCompileError("predicate count limit exceeded")
    if not isinstance(node, dict):
        raise RuleCompileError("predicate must be a mapping")
    keys = set(node)
    for combinator in ("all", "any"):
        if combinator in keys:
            if keys != {combinator}:
                raise RuleCompileError(f"{combinator} must be the only key")
            children = node[combinator]
            if not isinstance(children, list) or not children:
                raise RuleCompileError(f"{combinator} needs a non-empty list")
            return {combinator: [_predicate(c, ctx, depth + 1) for c in children]}
    if "not" in keys:
        if keys != {"not"}:
            raise RuleCompileError("not must be the only key")
        if not isinstance(node["not"], dict):
            raise RuleCompileError("not takes one predicate")
        return {"not": _predicate(node["not"], ctx, depth + 1)}
    if "ancestor" in keys:
        if keys != {"ancestor"} or ctx.fields is not ENDPOINT_FIELDS or ctx.in_ancestor:
            raise RuleCompileError("invalid ancestor predicate")
        body = node["ancestor"]
        if not isinstance(body, dict) or set(body) != {"max_depth", "match"}:
            raise RuleCompileError("ancestor requires max_depth and match")
        if not _is_int(body["max_depth"]) or not 1 <= body["max_depth"] <= 32:
            raise RuleCompileError("ancestor max_depth must be 1..32")
        ctx.in_ancestor = True
        try:
            inner = _predicate(body["match"], ctx, depth + 1)
        finally:
            ctx.in_ancestor = False
        for field in _fields_of(inner):
            if not field.startswith("process."):
                raise RuleCompileError("ancestor match may reference process.* fields only")
        return {"ancestor": {"max_depth": body["max_depth"], "match": inner}}
    return _leaf(node, ctx)


def _fields_of(pred: dict[str, Any]) -> list[str]:
    if "field" in pred:
        return [pred["field"]]
    if "all" in pred or "any" in pred:
        return [f for c in pred.get("all", pred.get("any", [])) for f in _fields_of(c)]
    if "not" in pred:
        return _fields_of(pred["not"])
    if "ancestor" in pred:
        return _fields_of(pred["ancestor"]["match"])
    return []


def _leaf(node: dict[str, Any], ctx: _Ctx) -> dict[str, Any]:
    keys = set(node)
    if not {"field", "op", "value"} <= keys or keys - {"field", "op", "value", "case_insensitive"}:
        raise RuleCompileError("leaf requires exactly field, op, value[, case_insensitive]")
    field, op, value = node["field"], node["op"], node["value"]
    if not isinstance(field, str) or field not in ctx.fields:
        raise RuleCompileError(f"unknown field: {field!r}")
    ftype = ctx.fields[field]
    ci = node.get("case_insensitive", False)
    if not isinstance(ci, bool):
        raise RuleCompileError("case_insensitive must be bool")

    if op == "exists":
        if not isinstance(value, bool) or ci:
            raise RuleCompileError("exists takes true/false")
        return {"field": field, "op": "exists", "value": value}

    if op == "in_ioc":
        if field not in IOC_FIELDS or ci:
            raise RuleCompileError("in_ioc is only valid for typed IOC fields")
        if not isinstance(value, str) or not IOC_SET_RE.match(value):
            raise RuleCompileError("invalid IOC set id")
        return {"field": field, "op": "in_ioc", "value": value}

    allowed = {"string": STRING_OPS, "int": INT_OPS, "bool": BOOL_OPS}[ftype]
    if field in DIGEST_FIELDS:
        allowed = {"eq", "in"}
    if op not in allowed:
        raise RuleCompileError(f"operator {op!r} not valid for {field}")
    if ci and ftype != "string":
        raise RuleCompileError("case_insensitive only valid for strings")

    if op == "in":
        if not isinstance(value, list) or not value or len(value) > MAX_IN_VALUES:
            raise RuleCompileError("in requires 1..10000 values")
        items = [_scalar(v, ftype, field, ctx) for v in value]
        canonical = sorted(set(items), key=lambda x: (str(type(x)), x))
        out: dict[str, Any] = {"field": field, "op": "in", "value": canonical}
    else:
        scalar = _scalar(value, ftype, field, ctx)
        if op == "contains" and (len(scalar) == 0 or len(scalar) > MAX_CONTAINS):
            raise RuleCompileError("contains operand must be 1..256 code points")
        if op in {"prefix", "suffix"} and len(scalar) == 0:
            raise RuleCompileError("prefix/suffix operand must be non-empty")
        out = {"field": field, "op": op, "value": scalar}
    if ci:
        out["case_insensitive"] = True
    return out


def _scalar(value: Any, ftype: str, field: str, ctx: _Ctx) -> Any:
    if ftype == "int":
        if not _is_int(value) or not INT64_MIN <= value <= INT64_MAX:
            raise RuleCompileError(f"{field} requires an int64 operand")
        return value
    if ftype == "bool":
        if not isinstance(value, bool):
            raise RuleCompileError(f"{field} requires a bool operand")
        return value
    if not isinstance(value, str) or len(value) > MAX_STRING:
        raise RuleCompileError(f"{field} requires a string operand")
    value = nfc(value)
    if field in DIGEST_FIELDS:
        _check_digest(value, DIGEST_FIELDS[field], ctx)
    return value


def _check_digest(value: str, length: int, ctx: _Ctx) -> None:
    if len(value) != length or not HEX_RE.match(value):
        raise RuleCompileError(f"digest must be {length} lowercase hex characters")
    if set(value) == {"0"}:
        raise RuleCompileError("all-zero digest is not a valid identity")
    if len(set(value)) == 1 and not ctx.allow_fixture_digests:
        raise RuleCompileError("repeated-character digest is a test fixture and cannot ship")


def _group_fields(v: Any, ctx: _Ctx, name: str) -> list[str]:
    if not isinstance(v, list) or len(v) > 8 or len(set(v)) != len(v):
        raise RuleCompileError(f"{name} must be a list of up to 8 unique fields")
    for f in v:
        if not isinstance(f, str) or f not in ctx.fields:
            raise RuleCompileError(f"unknown {name} field {f!r}")
    return list(v)


def _window(v: Any) -> int:
    if not _is_int(v) or not 1 <= v <= 86_400:
        raise RuleCompileError("window_seconds must be 1..86400")
    return v


def _correlation(c: Any, ctx: _Ctx) -> dict[str, Any]:
    if not isinstance(c, dict):
        raise RuleCompileError("correlation must be a mapping")
    kind = c.get("type")
    if kind == "count":
        if set(c) - {"type", "window_seconds", "threshold", "group_by", "distinct"} or not {
            "window_seconds",
            "threshold",
            "group_by",
        } <= set(c):
            raise RuleCompileError("invalid count correlation keys")
        if not _is_int(c["threshold"]) or not 2 <= c["threshold"] <= 1024:
            raise RuleCompileError("threshold must be 2..1024")
        out = {
            "type": "count",
            "window_seconds": _window(c["window_seconds"]),
            "threshold": c["threshold"],
            "group_by": _group_fields(c["group_by"], ctx, "group_by"),
        }
        if "distinct" in c:
            if not isinstance(c["distinct"], str) or c["distinct"] not in ctx.fields:
                raise RuleCompileError("unknown distinct field")
            out["distinct"] = c["distinct"]
        return out
    if kind == "sequence":
        if set(c) != {"type", "window_seconds", "group_by", "steps"}:
            raise RuleCompileError("invalid sequence correlation keys")
        steps = c["steps"]
        if not isinstance(steps, list) or not 2 <= len(steps) <= 8:
            raise RuleCompileError("sequence requires 2..8 steps")
        return {
            "type": "sequence",
            "window_seconds": _window(c["window_seconds"]),
            "group_by": _group_fields(c["group_by"], ctx, "group_by"),
            "steps": [_predicate(s, ctx, 1) for s in steps],
        }
    raise RuleCompileError("unknown correlation type")


def _fleet(f: Any, ctx: _Ctx) -> dict[str, Any]:
    if not isinstance(f, dict) or set(f) != {"type", "window_seconds", "min_devices", "group_by", "match"}:
        raise RuleCompileError("invalid fleet block")
    if f["type"] != "distinct_devices":
        raise RuleCompileError("unsupported fleet rule type")
    if not _is_int(f["min_devices"]) or not 2 <= f["min_devices"] <= 1000:
        raise RuleCompileError("min_devices must be 2..1000")
    group_by = _group_fields(f["group_by"], ctx, "group_by")
    if not group_by:
        raise RuleCompileError("fleet rules need a group_by key")
    return {
        "type": "distinct_devices",
        "window_seconds": _window(f["window_seconds"]),
        "min_devices": f["min_devices"],
        "group_by": group_by,
        "match": _predicate(f["match"], ctx, 0),
    }
