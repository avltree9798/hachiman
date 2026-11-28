import pytest

from hachiman_rules.golden import (
    BUNDLE,
    CATALOG_COMPILED,
    bundle_bytes,
    build_catalog,
    catalog_bytes,
    compile_endpoint_rules,
    run_vector,
)

CATALOG = build_catalog()["vectors"]


@pytest.mark.parametrize("vector", CATALOG, ids=[v["name"] for v in CATALOG])
def test_catalog_fixture_outcomes(vector):
    assert run_vector(vector) == vector["expected"]


def test_every_shipped_rule_has_positive_negative_and_missing_capability_fixtures():
    by_rule: dict[str, set[str]] = {}
    for v in CATALOG:
        rid = v["rule"]["id"]
        kinds = by_rule.setdefault(rid, set())
        for exp in v["expected"]:
            kinds.add(exp["result"])
        if set(v["rule"]["required_capabilities"]) - set(v["capabilities"]):
            assert all(e["result"] == "unknown" for e in v["expected"])
            kinds.add("missing_capability")
    for rid in compile_endpoint_rules():
        assert {"match", "no_match", "missing_capability"} <= by_rule.get(rid, set()), rid


def test_shipped_rules_are_alert_only_and_documented():
    for rid, r in compile_endpoint_rules().items():
        assert r["action"] == "alert"
        assert r["description"] and r["false_positives"] and r["severity_rationale"], rid


def test_bundle_and_catalog_artifacts_up_to_date():
    assert BUNDLE.read_bytes() == bundle_bytes(), "run scripts/build_rules.py"
    assert CATALOG_COMPILED.read_bytes() == catalog_bytes(), "run scripts/build_rules.py"
