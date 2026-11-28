import copy
import json

import pytest

from hachiman_rules.compiler import (
    RuleCompileError,
    canonical_json,
    compile_rule_source,
    compile_rule_document,
    content_digest,
)

SHA_A = "0123456789abcdef" * 4
CDH_B = "fedcba9876543210fedcba9876543210fedcba98"

BASE = {
    "schema_version": 1,
    "id": "EXEC-003",
    "version": 1,
    "platform": "macos",
    "scope": "endpoint",
    "title": "Executable matches a curated malicious code identity",
    "description": "Matches typed IOC digests.",
    "severity": "high",
    "severity_rationale": "Known malicious code identity.",
    "confidence": "high",
    "false_positives": ["IOC quality issues"],
    "required_capabilities": ["process.exec"],
    "match": {
        "any": [
            {"field": "process.sha256", "op": "in", "value": [SHA_A]},
            {"field": "process.cdhash", "op": "in", "value": [CDH_B]},
        ]
    },
    "dedup_window_seconds": 3600,
    "action": "alert",
}


def doc(**overrides):
    d = copy.deepcopy(BASE)
    for k, v in overrides.items():
        if v is ...:
            d.pop(k, None)
        else:
            d[k] = v
    return d


def test_compiles_valid_rule_and_normalises_platform_list():
    ast = compile_rule_document(doc())
    assert ast["platforms"] == ["macos"]
    assert "platform" not in ast
    assert ast["match"]["any"][0] == {"field": "process.sha256", "op": "in", "value": [SHA_A]}


def test_compile_from_yaml_source_equals_document_path():
    yaml_src = f"""
schema_version: 1
id: EXEC-003
version: 1
platform: macos
scope: endpoint
title: Executable matches a curated malicious code identity
description: Matches typed IOC digests.
severity: high
severity_rationale: Known malicious code identity.
confidence: high
false_positives: [IOC quality issues]
required_capabilities: [process.exec]
match:
  any:
    - field: process.sha256
      op: in
      value: ["{SHA_A}"]
    - field: process.cdhash
      op: in
      value: ["{CDH_B}"]
dedup_window_seconds: 3600
action: alert
"""
    assert compile_rule_source(yaml_src) == compile_rule_document(doc())


def test_canonical_json_is_deterministic_sorted_and_compact():
    a = compile_rule_document(doc())
    b = compile_rule_document(json.loads(json.dumps(doc(), sort_keys=False)))
    assert canonical_json(a) == canonical_json(b)
    text = canonical_json(a).decode()
    assert ", " not in text and ": " not in text
    assert content_digest(a) == content_digest(b)
    assert len(content_digest(a)) == 64


def test_in_values_are_sorted_and_deduplicated_canonically():
    rule = doc(match={"field": "process.signing_id", "op": "in", "value": ["b", "a", "b"]})
    assert compile_rule_document(rule)["match"]["value"] == ["a", "b"]


def test_strings_are_nfc_normalised():
    rule = doc(match={"field": "process.executable_basename", "op": "eq", "value": "café"})
    assert compile_rule_document(rule)["match"]["value"] == "café"


@pytest.mark.parametrize(
    "overrides",
    [
        {"schema_version": 2},
        {"id": "exec-3"},
        {"version": 0},
        {"version": True},
        {"platform": "windows"},
        {"platform": []},
        {"scope": "cloud"},
        {"severity": "severe"},
        {"confidence": "certain"},
        {"action": "kill"},
        {"dedup_window_seconds": 10},
        {"dedup_window_seconds": 100000},
        {"required_capabilities": ["process.telepathy"]},
        {"title": "x" * 201},
        {"description": ...},
        {"false_positives": ...},
        {"severity_rationale": ...},
        {"unknown_top_level": 1},
        {"match": {"field": "process.nonexistent", "op": "eq", "value": "x"}},
        {"match": {"field": "process.pid", "op": "eq", "value": "1"}},  # type mismatch
        {"match": {"field": "process.pid", "op": "prefix", "value": 1}},
        {"match": {"field": "process.pid", "op": "gt", "value": 1.5}},
        {"match": {"field": "process.pid", "op": "gt", "value": True}},
        {"match": {"field": "process.signing_id", "op": "regex", "value": ".*"}},
        {"match": {"field": "process.signing_id", "op": "in", "value": []}},
        {"match": {"field": "process.signing_id", "op": "in", "value": ["a", 1]}},
        {"match": {"field": "process.signing_id", "op": "contains", "value": "x" * 257}},
        {"match": {"field": "process.signing_id", "op": "contains", "value": ""}},
        {"match": {"field": "process.pid", "op": "eq", "value": 1, "case_insensitive": True}},
        {"match": {"field": "process.signing_id", "op": "exists", "value": "yes"}},
        {"match": {"all": []}},
        {"match": {"any": []}},
        {"match": {"all": [], "any": []}},
        {"match": {"not": [{"field": "kind", "op": "eq", "value": "x"}]}},
        {"match": {"field": "kind", "op": "eq", "value": "x", "extra": 1}},
        {"match": {"ancestor": {"max_depth": 0, "match": {"field": "kind", "op": "eq", "value": "x"}}}},
        {"match": {"ancestor": {"max_depth": 33, "match": {"field": "kind", "op": "eq", "value": "x"}}}},
        {"match": {"field": "process.sha256", "op": "in", "value": ["ABC"]}},
        {"match": {"field": "process.sha256", "op": "in", "value": [SHA_A.upper()]}},
        {"match": {"field": "process.cdhash", "op": "in", "value": [SHA_A]}},  # wrong algorithm length
        {"match": {"field": "process.cdhash", "op": "eq", "value": "0" * 40}},  # all-zero cdhash
        {"match": {"field": "process.sha256", "op": "prefix", "value": "ab"}},  # digests: eq/in only
        {"attack": ["not-a-technique"]},
    ],
)
def test_rejects_invalid_rules(overrides):
    with pytest.raises(RuleCompileError):
        compile_rule_document(doc(**overrides))


def test_rejects_repeated_character_fixture_digests_unless_allowed():
    rule = doc(match={"field": "process.sha256", "op": "in", "value": ["a" * 64]})
    with pytest.raises(RuleCompileError, match="fixture"):
        compile_rule_document(rule)
    assert compile_rule_document(rule, allow_fixture_digests=True)["match"]["value"] == ["a" * 64]


def test_predicate_node_and_depth_limits():
    leaf = {"field": "kind", "op": "eq", "value": "process.exec"}
    wide = {"any": [leaf] * 513}
    with pytest.raises(RuleCompileError, match="predicate"):
        compile_rule_document(doc(match=wide))
    deep = leaf
    for _ in range(17):
        deep = {"not": deep}
    with pytest.raises(RuleCompileError, match="depth"):
        compile_rule_document(doc(match=deep))


def test_in_list_size_limit():
    values = [f"id{i}" for i in range(10001)]
    with pytest.raises(RuleCompileError):
        compile_rule_document(doc(match={"field": "process.signing_id", "op": "in", "value": values}))


def test_ioc_reference_requires_digest_or_hostname_field():
    ok = doc(match={"field": "process.sha256", "op": "in_ioc", "value": "malware-exec"})
    assert compile_rule_document(ok)["match"]["op"] == "in_ioc"
    with pytest.raises(RuleCompileError):
        compile_rule_document(doc(match={"field": "process.signing_id", "op": "in_ioc", "value": "x"}))
    with pytest.raises(RuleCompileError):
        compile_rule_document(doc(match={"field": "process.sha256", "op": "in_ioc", "value": "Bad Set!"}))


def test_count_correlation_validated():
    corr = {"type": "count", "window_seconds": 60, "threshold": 5, "group_by": ["device_id"]}
    ast = compile_rule_document(doc(correlation=corr))
    assert ast["correlation"]["threshold"] == 5
    for bad in [
        {**corr, "threshold": 1},
        {**corr, "window_seconds": 0},
        {**corr, "group_by": ["nope.field"]},
        {**corr, "distinct": "nope.field"},
        {**corr, "type": "rolling"},
        {**corr, "extra": True},
        {**corr, "group_by": ["device_id"] * 9},
    ]:
        with pytest.raises(RuleCompileError):
            compile_rule_document(doc(correlation=bad))


def test_sequence_correlation_validated():
    step = {"field": "kind", "op": "eq", "value": "process.exec"}
    corr = {"type": "sequence", "window_seconds": 60, "group_by": ["device_id"], "steps": [step, step]}
    assert len(compile_rule_document(doc(correlation=corr))["correlation"]["steps"]) == 2
    with pytest.raises(RuleCompileError):
        compile_rule_document(doc(correlation={**corr, "steps": [step]}))
    with pytest.raises(RuleCompileError):
        compile_rule_document(doc(correlation={**corr, "steps": [step] * 9}))


def test_fleet_scope_requires_fleet_block_and_rejects_endpoint_fields():
    fleet = doc(
        id="FLEET-001",
        scope="fleet",
        platform=["macos", "ios"],
        required_capabilities=[],
        match=...,
        fleet={
            "type": "distinct_devices",
            "window_seconds": 86400,
            "min_devices": 2,
            "group_by": ["alert.ioc"],
            "match": {"field": "alert.confidence", "op": "eq", "value": "high"},
        },
    )
    ast = compile_rule_document(fleet)
    assert ast["scope"] == "fleet" and ast["platforms"] == ["ios", "macos"]
    bad = copy.deepcopy(fleet)
    bad["fleet"]["match"] = {"field": "process.pid", "op": "eq", "value": 1}
    with pytest.raises(RuleCompileError):
        compile_rule_document(bad)
    with pytest.raises(RuleCompileError):
        compile_rule_document(doc(scope="fleet"))  # endpoint match block on fleet rule


def test_nested_ancestor_is_rejected():
    inner = {"ancestor": {"max_depth": 1, "match": {"field": "process.pid", "op": "eq", "value": 1}}}
    with pytest.raises(RuleCompileError):
        compile_rule_document(doc(match={"ancestor": {"max_depth": 2, "match": inner}}))
