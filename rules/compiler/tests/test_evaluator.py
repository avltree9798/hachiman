import pytest

from hachiman_rules.evaluator import (
    MATCH,
    NO_MATCH,
    UNKNOWN,
    RuleEngine,
    evaluate_predicate,
    parse_utc_micros,
)

T, F, U = True, False, None


def leaf(field, op, value, **kw):
    return {"field": field, "op": op, "value": value, **kw}


EV = {
    "event_id": "e1",
    "kind": "process.exec",
    "occurred_at": "2026-11-27T10:00:00Z",
    "process": {
        "pid": 42,
        "executable_path": "/Users/dev/Downloads/Tool",
        "executable_basename": "Tool",
        "signing_id": None,
        "is_platform_binary": False,
        "sha256": "ab" * 32,
    },
}


@pytest.mark.parametrize(
    "pred,expected",
    [
        (leaf("kind", "eq", "process.exec"), T),
        (leaf("kind", "eq", "process.exit"), F),
        (leaf("process.signing_id", "eq", "x"), U),  # null -> unknown
        (leaf("process.team_id", "eq", "x"), U),  # missing -> unknown
        (leaf("process.pid", "eq", 42), T),
        (leaf("process.pid", "eq", "42"), F),  # type-strict
        (leaf("process.is_platform_binary", "eq", 0), F),  # bool is not int
        (leaf("process.pid", "gt", 41), T),
        (leaf("process.pid", "lte", 41), F),
        (leaf("process.pid", "in", [1, 42]), T),
        (leaf("process.executable_path", "prefix", "/Users/"), T),
        (leaf("process.executable_path", "suffix", "/tool"), F),
        (leaf("process.executable_path", "suffix", "/tool", case_insensitive=True), T),
        (leaf("process.executable_path", "contains", "Downloads"), T),
        (leaf("process.signing_id", "exists", False), T),
        (leaf("process.signing_id", "exists", True), F),
        (leaf("process.executable_path", "exists", True), T),
        ({"not": leaf("process.signing_id", "eq", "x")}, U),
        ({"not": leaf("kind", "eq", "x")}, T),
        ({"all": [leaf("kind", "eq", "process.exec"), leaf("process.signing_id", "eq", "x")]}, U),
        ({"all": [leaf("kind", "eq", "nope"), leaf("process.signing_id", "eq", "x")]}, F),
        ({"any": [leaf("kind", "eq", "process.exec"), leaf("process.signing_id", "eq", "x")]}, T),
        ({"any": [leaf("kind", "eq", "nope"), leaf("process.signing_id", "eq", "x")]}, U),
        ({"any": [leaf("kind", "eq", "nope"), leaf("kind", "eq", "nope2")]}, F),
    ],
)
def test_three_valued_leaf_and_combinators(pred, expected):
    assert evaluate_predicate(pred, EV) is expected


def test_nfc_normalisation_on_event_values():
    ev = {"process": {"executable_basename": "café"}}
    assert evaluate_predicate(leaf("process.executable_basename", "eq", "café"), ev) is True


def test_case_insensitive_folds_ascii_only():
    ev = {"process": {"executable_basename": "ÄBC"}}
    assert evaluate_predicate(leaf("process.executable_basename", "eq", "Äbc", case_insensitive=True), ev) is True
    assert evaluate_predicate(leaf("process.executable_basename", "eq", "äbc", case_insensitive=True), ev) is False


def test_contains_on_oversized_value_is_unknown():
    ev = {"process": {"executable_path": "a" * 8193}}
    assert evaluate_predicate(leaf("process.executable_path", "contains", "a"), ev) is None
    ev = {"process": {"executable_path": "a" * 8192}}
    assert evaluate_predicate(leaf("process.executable_path", "contains", "a"), ev) is True


def test_non_dict_intermediate_is_unknown():
    assert evaluate_predicate(leaf("process.pid", "eq", 1), {"process": "oops"}) is None


def test_float_in_event_is_type_mismatch():
    assert evaluate_predicate(leaf("process.pid", "eq", 1), {"process": {"pid": 1.0}}) is False


ANC = {"ancestor": {"max_depth": 2, "match": leaf("process.executable_basename", "eq", "node")}}


def test_ancestor_true_false_unknown():
    chain = [{"executable_basename": "sh"}, {"executable_basename": "node"}]
    assert evaluate_predicate(ANC, EV, {"chain": chain, "complete": True}) is True
    chain2 = [{"executable_basename": "sh"}, {"executable_basename": "zsh"}, {"executable_basename": "node"}]
    assert evaluate_predicate(ANC, EV, {"chain": chain2, "complete": True}) is False  # beyond depth
    assert evaluate_predicate(ANC, EV, {"chain": [{"executable_basename": "sh"}], "complete": False}) is None
    assert evaluate_predicate(ANC, EV, {"chain": [{"executable_basename": "sh"}], "complete": True}) is False
    assert evaluate_predicate(ANC, EV, None) is None  # no ancestry at all
    assert evaluate_predicate(ANC, EV, {"chain": [{"executable_basename": None}], "complete": True}) is None


def test_in_ioc_digest_and_domain_suffix():
    iocs = {"bad-exec": {"ab" * 32}, "bad-domains": {"evil.example"}}
    assert evaluate_predicate(leaf("process.sha256", "in_ioc", "bad-exec"), EV, iocs=iocs) is True
    assert evaluate_predicate(leaf("process.sha256", "in_ioc", "missing-set"), EV, iocs=iocs) is None
    for host, exp in [
        ("evil.example", True),
        ("A.Evil.Example.", True),
        ("notevil.example", False),
        ("evil.example.com", False),
    ]:
        ev = {"url": {"hostname": host}}
        assert evaluate_predicate(leaf("url.hostname", "in_ioc", "bad-domains"), ev, iocs=iocs) is exp, host


@pytest.mark.parametrize(
    "text,micros",
    [
        ("1970-01-01T00:00:00Z", 0),
        ("1970-01-01T00:00:00.5Z", 500_000),
        ("2000-02-29T00:00:00Z", 951_782_400_000_000),
        ("2026-11-27T10:00:00.123456789Z", 1_795_773_600_123_456),
    ],
)
def test_parse_utc_micros(text, micros):
    assert parse_utc_micros(text) == micros


@pytest.mark.parametrize(
    "text",
    [
        "2026-11-27T10:00:00",
        "2026-11-27T10:00:00+00:00",
        "2026-11-27 10:00:00Z",
        "2026-02-29T00:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-11-27T24:00:00Z",
        "2026-11-27T10:00:60Z",
        "2026-11-27T10:00:00.Z",
        "2026-11-27T10:00:00.1234567890Z",
        "２０２６-11-27T10:00:00Z",  # non-ASCII digits
        None,
        12,
    ],
)
def test_parse_utc_micros_rejects(text):
    assert parse_utc_micros(text) is None


def _rule(match, correlation=None, caps=None):
    r = {"id": "TEST-001", "match": match, "required_capabilities": caps or []}
    if correlation:
        r["correlation"] = correlation
    return r


def ev(eid, ts, **process):
    return {"event": {"event_id": eid, "device_id": "d1", "kind": "process.exec", "occurred_at": ts, "process": process}}


def test_engine_stateless_match_and_missing_capability():
    eng = RuleEngine(_rule(leaf("kind", "eq", "process.exec")))
    assert eng.process(ev("a", "2026-01-01T00:00:00Z")) == (MATCH, ["a"])
    eng = RuleEngine(_rule(leaf("kind", "eq", "process.exec"), caps=["process.exec"]), capabilities=set())
    assert eng.process(ev("a", "2026-01-01T00:00:00Z"))[0] == UNKNOWN


def test_count_correlation_threshold_window_and_late():
    corr = {"type": "count", "window_seconds": 60, "threshold": 3, "group_by": ["device_id"]}
    eng = RuleEngine(_rule(leaf("kind", "eq", "process.exec"), corr))
    assert eng.process(ev("a", "2026-01-01T00:00:00Z")) == (NO_MATCH, [])
    assert eng.process(ev("b", "2026-01-01T00:00:30Z")) == (NO_MATCH, [])
    assert eng.process(ev("c", "2026-01-01T00:01:00Z")) == (MATCH, ["a", "b", "c"])  # inclusive boundary
    assert eng.process(ev("b", "2026-01-01T00:00:30Z")) == (NO_MATCH, [])  # duplicate replay
    assert eng.process(ev("d", "2026-01-01T00:02:01Z")) == (NO_MATCH, [])
    assert eng.process(ev("z", "2026-01-01T00:00:59Z")) == (UNKNOWN, [])  # late (< max - W)
    assert eng.stats["late"] == 1


def test_count_distinct_and_unknown_group_key():
    corr = {"type": "count", "window_seconds": 60, "threshold": 2, "group_by": ["device_id"], "distinct": "process.sha256"}
    eng = RuleEngine(_rule(leaf("kind", "eq", "process.exec"), corr))
    assert eng.process(ev("a", "2026-01-01T00:00:00Z", sha256="1" * 64))[0] == NO_MATCH
    assert eng.process(ev("b", "2026-01-01T00:00:01Z", sha256="1" * 64))[0] == NO_MATCH
    assert eng.process(ev("c", "2026-01-01T00:00:02Z", sha256="2" * 64)) == (MATCH, ["a", "c"])
    assert eng.process(ev("d", "2026-01-01T00:00:03Z"))[0] == UNKNOWN  # distinct unknown


def test_count_out_of_order_insertion_fires_deterministically():
    corr = {"type": "count", "window_seconds": 10, "threshold": 2, "group_by": ["device_id"]}
    eng = RuleEngine(_rule(leaf("kind", "eq", "process.exec"), corr))
    assert eng.process(ev("b", "2026-01-01T00:00:05Z"))[0] == NO_MATCH
    assert eng.process(ev("a", "2026-01-01T00:00:00Z")) == (MATCH, ["a", "b"])


def test_sequence_correlation_in_order_and_out_of_order():
    corr = {
        "type": "sequence",
        "window_seconds": 60,
        "group_by": ["device_id"],
        "steps": [leaf("process.executable_basename", "eq", "curl"), leaf("process.executable_basename", "eq", "sh")],
    }
    eng = RuleEngine(_rule(leaf("kind", "eq", "process.exec"), corr))
    assert eng.process(ev("a", "2026-01-01T00:00:00Z", executable_basename="curl"))[0] == NO_MATCH
    assert eng.process(ev("x", "2026-01-01T00:00:10Z", executable_basename="ls"))[0] == NO_MATCH
    assert eng.process(ev("b", "2026-01-01T00:00:20Z", executable_basename="sh")) == (MATCH, ["a", "b"])
    # same final event never fires twice
    assert eng.process(ev("b", "2026-01-01T00:00:20Z", executable_basename="sh"))[0] == NO_MATCH
    # out of order: sh arrives before curl
    eng2 = RuleEngine(_rule(leaf("kind", "eq", "process.exec"), corr))
    assert eng2.process(ev("s", "2026-01-01T00:00:20Z", executable_basename="sh"))[0] == NO_MATCH
    assert eng2.process(ev("c", "2026-01-01T00:00:05Z", executable_basename="curl")) == (MATCH, ["c", "s"])
    # outside window
    eng3 = RuleEngine(_rule(leaf("kind", "eq", "process.exec"), corr))
    eng3.process(ev("a", "2026-01-01T00:00:00Z", executable_basename="curl"))
    assert eng3.process(ev("b", "2026-01-01T00:01:01Z", executable_basename="sh"))[0] == NO_MATCH


def test_group_and_entry_caps_are_bounded_and_counted():
    corr = {"type": "count", "window_seconds": 86400, "threshold": 2000, "group_by": ["process.pid"]}
    eng = RuleEngine(_rule(leaf("kind", "eq", "process.exec"), corr), max_groups=4, max_entries=3)
    for i in range(6):
        eng.process(ev(f"g{i}", "2026-01-01T00:00:00Z", pid=i))
    assert len(eng._groups) == 4 and eng.stats["groups_evicted"] == 2
    for i in range(5):
        eng.process(ev(f"e{i}", f"2026-01-01T00:00:0{i}Z", pid=99))
    assert eng.stats["entries_evicted"] == 2


def test_integer_outside_int64_is_type_mismatch():
    assert evaluate_predicate(leaf("process.pid", "gt", 0), {"process": {"pid": 2**63}}) is False
