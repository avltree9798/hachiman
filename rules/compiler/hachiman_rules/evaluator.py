"""Reference evaluator for compiled rule ASTs. See docs/detection/operator-semantics.md.

The Swift evaluator (HachimanRules) must produce identical results on the
shared golden vectors. Truth values: True, False, None (unknown).
"""

from __future__ import annotations

import json
import re
import unicodedata
from bisect import insort
from collections import OrderedDict
from typing import Any, Iterable, Mapping

MATCH = "match"
NO_MATCH = "no_match"
UNKNOWN = "unknown"

MAX_CONTAINS_SUBJECT = 8192
MAX_GROUPS = 4096
MAX_ENTRIES = 1024
MAX_EVIDENCE = 50

_MISSING = object()
_TIME_RE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z\Z", re.ASCII)


def _nfc(s: str) -> str:
    return unicodedata.normalize("NFC", s)


def _ascii_fold(s: str) -> str:
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def _days_from_civil(y: int, m: int, d: int) -> int:
    # Howard Hinnant's algorithm; mirrored exactly in Swift.
    y -= m <= 2
    era = (y if y >= 0 else y - 399) // 400
    yoe = y - era * 400
    doy = (153 * (m + (-3 if m > 2 else 9)) + 2) // 5 + d - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def _is_leap(y: int) -> bool:
    return y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)


def parse_utc_micros(value: Any) -> int | None:
    if not isinstance(value, str):
        return None
    m = _TIME_RE.match(value)
    if not m:
        return None
    y, mo, d, h, mi, s = (int(g) for g in m.groups()[:6])
    frac = m.group(7) or ""
    if not (1 <= y <= 9999 and 1 <= mo <= 12 and 0 <= h <= 23 and 0 <= mi <= 59 and 0 <= s <= 59):
        return None
    mdays = [31, 29 if _is_leap(y) else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1]
    if not 1 <= d <= mdays:
        return None
    micros = int((frac + "000000")[:6])
    return ((_days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s) * 1_000_000) + micros


def resolve(event: Any, path: str) -> Any:
    cur = event
    for part in path.split("."):
        if not isinstance(cur, Mapping):
            return _MISSING
        cur = cur.get(part, _MISSING)
        if cur is _MISSING:
            return _MISSING
    return cur


def _known(value: Any) -> bool:
    return value is not _MISSING and value is not None


def _type_of(value: Any) -> str | None:
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        # Out-of-range integers are not int64 values; Swift cannot represent
        # them as Int64 either, so both treat them as a type mismatch.
        return "int" if -(2**63) <= value <= 2**63 - 1 else None
    if isinstance(value, str):
        return "string"
    return None


def _strip_host(host: str) -> str:
    host = _ascii_fold(_nfc(host))
    return host[:-1] if host.endswith(".") else host


def _leaf(pred: Mapping[str, Any], event: Any, iocs: Mapping[str, Iterable[str]] | None) -> bool | None:
    op = pred["op"]
    operand = pred["value"]
    value = resolve(event, pred["field"])
    if op == "exists":
        return _known(value) == operand
    if not _known(value):
        return None
    if op == "in_ioc":
        if iocs is None or operand not in iocs:
            return None
        if not isinstance(value, str):
            return False
        indicators = iocs[operand]
        if pred["field"] in ("url.hostname",):
            host = _strip_host(value)
            if not host:
                return False
            labels = host.split(".")
            return any(".".join(labels[i:]) in indicators for i in range(len(labels)))
        return _ascii_fold(value) in indicators

    vtype = _type_of(value)
    sample = operand[0] if op == "in" else operand
    otype = _type_of(sample)
    if vtype is None or vtype != otype:
        return False
    if vtype == "string":
        ci = pred.get("case_insensitive", False)
        subject = _nfc(value)
        if op == "contains" and len(subject) > MAX_CONTAINS_SUBJECT:
            return None

        def norm(s: str) -> str:
            s = _nfc(s)
            return _ascii_fold(s) if ci else s

        subject = _ascii_fold(subject) if ci else subject
        if op == "eq":
            return subject == norm(operand)
        if op == "in":
            return any(subject == norm(o) for o in operand)
        if op == "prefix":
            return subject.startswith(norm(operand))
        if op == "suffix":
            return subject.endswith(norm(operand))
        if op == "contains":
            return norm(operand) in subject
        raise ValueError(f"unsupported op {op}")
    if op == "eq":
        return value == operand
    if op == "in":
        return value in operand
    if vtype == "int":
        if op == "gt":
            return value > operand
        if op == "gte":
            return value >= operand
        if op == "lt":
            return value < operand
        if op == "lte":
            return value <= operand
    raise ValueError(f"unsupported op {op}")


def evaluate_predicate(
    pred: Mapping[str, Any],
    event: Any,
    ancestry: Mapping[str, Any] | None = None,
    iocs: Mapping[str, Iterable[str]] | None = None,
) -> bool | None:
    if "all" in pred:
        result: bool | None = True
        for child in pred["all"]:
            r = evaluate_predicate(child, event, ancestry, iocs)
            if r is False:
                return False
            if r is None:
                result = None
        return result
    if "any" in pred:
        result = False
        for child in pred["any"]:
            r = evaluate_predicate(child, event, ancestry, iocs)
            if r is True:
                return True
            if r is None:
                result = None
        return result
    if "not" in pred:
        r = evaluate_predicate(pred["not"], event, ancestry, iocs)
        return None if r is None else not r
    if "ancestor" in pred:
        body = pred["ancestor"]
        if not isinstance(ancestry, Mapping) or not isinstance(ancestry.get("chain"), list):
            return None
        chain = ancestry["chain"]
        complete = ancestry.get("complete") is True
        depth = body["max_depth"]
        saw_unknown = False
        for node in chain[:depth]:
            r = evaluate_predicate(body["match"], {"process": node}, None, iocs)
            if r is True:
                return True
            if r is None:
                saw_unknown = True
        if saw_unknown or (not complete and len(chain) < depth):
            return None
        return False
    return _leaf(pred, event, iocs)


def _utf8_key(eid: str) -> bytes:
    return eid.encode("utf-8")


class RuleEngine:
    """Stateful evaluator for one compiled rule (bounded state)."""

    def __init__(
        self,
        rule: Mapping[str, Any],
        *,
        capabilities: set[str] | None = None,
        iocs: Mapping[str, Iterable[str]] | None = None,
        max_groups: int = MAX_GROUPS,
        max_entries: int = MAX_ENTRIES,
    ) -> None:
        self.rule = rule
        self.capabilities = capabilities
        self.iocs = iocs
        self.max_groups = max_groups
        self.max_entries = max_entries
        self.corr = rule.get("correlation")
        self._groups: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self.stats = {"late": 0, "groups_evicted": 0, "entries_evicted": 0, "unknown": 0}

    def _missing_capability(self) -> bool:
        if self.capabilities is None:
            return False
        return any(c not in self.capabilities for c in self.rule.get("required_capabilities", []))

    def process(self, item: Mapping[str, Any]) -> tuple[str, list[str]]:
        event = item.get("event", {})
        ancestry = item.get("ancestry")
        eid = event.get("event_id") if isinstance(event, Mapping) else None
        if not isinstance(eid, str) or self._missing_capability():
            return self._unknown()
        r = evaluate_predicate(self.rule["match"], event, ancestry, self.iocs)
        if self.corr is None:
            if r is True:
                return MATCH, [eid]
            return (NO_MATCH, []) if r is False else self._unknown()
        if r is None:
            return self._unknown()
        if r is False:
            return NO_MATCH, []
        if self.corr["type"] == "count":
            return self._count(event, eid)
        return self._sequence(event, ancestry, eid)

    def _unknown(self) -> tuple[str, list[str]]:
        self.stats["unknown"] += 1
        return UNKNOWN, []

    def _group_key(self, event: Any) -> str | None:
        parts = []
        for f in self.corr["group_by"]:
            v = resolve(event, f)
            if not _known(v) or _type_of(v) is None:
                return None
            parts.append([_type_of(v), _nfc(v) if isinstance(v, str) else v])
        return json.dumps(parts, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    def _admit(self, event: Any, eid: str) -> tuple[dict[str, Any], int] | None:
        """Returns (group, time) or None if the event must be reported unknown.
        Raises _Duplicate for replayed event IDs."""
        key = self._group_key(event)
        t = parse_utc_micros(event.get("occurred_at"))
        if key is None or t is None:
            return None
        window = self.corr["window_seconds"] * 1_000_000
        group = self._groups.get(key)
        if group is not None:
            if t < group["max_time"] - window:
                self.stats["late"] += 1
                return None
            if eid in group["ids"]:
                raise _Duplicate()
            self._groups.move_to_end(key)
        else:
            if len(self._groups) >= self.max_groups:
                self._groups.popitem(last=False)
                self.stats["groups_evicted"] += 1
            group = {"entries": [], "ids": set(), "max_time": t, "reported": set()}
            self._groups[key] = group
        return group, t

    def _insert(self, group: dict[str, Any], entry: tuple) -> None:
        insort(group["entries"], entry)
        group["ids"].add(entry[2])
        group["max_time"] = max(group["max_time"], entry[0])
        window = self.corr["window_seconds"] * 1_000_000
        floor = group["max_time"] - window
        while group["entries"] and (group["entries"][0][0] < floor or len(group["entries"]) > self.max_entries):
            old = group["entries"].pop(0)
            group["ids"].discard(old[2])
            group["reported"].discard(old[2])
            if old[0] >= floor:
                self.stats["entries_evicted"] += 1

    def _count(self, event: Any, eid: str) -> tuple[str, list[str]]:
        distinct_field = self.corr.get("distinct")
        if distinct_field is not None:
            dv = resolve(event, distinct_field)
            if not _known(dv) or _type_of(dv) is None:
                return self._unknown()
            dkey = json.dumps([_type_of(dv), _nfc(dv) if isinstance(dv, str) else dv], ensure_ascii=False)
        else:
            dkey = json.dumps(["event_id", eid])
        try:
            admitted = self._admit(event, eid)
        except _Duplicate:
            return NO_MATCH, []
        if admitted is None:
            return self._unknown()
        group, t = admitted
        # entries: (time, utf8 id bytes, id, distinct key)
        self._insert(group, (t, _utf8_key(eid), eid, dkey))
        entries = group["entries"]
        window = self.corr["window_seconds"] * 1_000_000
        if (t, _utf8_key(eid)) not in {(e[0], e[1]) for e in entries}:
            return NO_MATCH, []  # evicted immediately by the entry cap
        for start in entries:
            s = start[0]
            if not s <= t <= s + window:
                continue
            seen: dict[str, str] = {}
            for e in entries:
                if s <= e[0] <= s + window and e[3] not in seen:
                    seen[e[3]] = e[2]
            if len(seen) >= self.corr["threshold"]:
                ordered = [e[2] for e in entries if s <= e[0] <= s + window and seen.get(e[3]) == e[2]]
                return MATCH, ordered[:MAX_EVIDENCE]
        return NO_MATCH, []

    def _sequence(self, event: Any, ancestry: Any, eid: str) -> tuple[str, list[str]]:
        steps = self.corr["steps"]
        matched: list[int] = []
        saw_unknown = False
        for i, step in enumerate(steps):
            r = evaluate_predicate(step, event, ancestry, self.iocs)
            if r is True:
                matched.append(i)
            elif r is None:
                saw_unknown = True
        if not matched:
            return self._unknown() if saw_unknown else (NO_MATCH, [])
        try:
            admitted = self._admit(event, eid)
        except _Duplicate:
            return NO_MATCH, []
        if admitted is None:
            return self._unknown()
        group, t = admitted
        self._insert(group, (t, _utf8_key(eid), eid, frozenset(matched)))
        entries = group["entries"]
        window = self.corr["window_seconds"] * 1_000_000
        last = len(steps) - 1
        evidence: list[str] = []
        for idx, cand in enumerate(entries):
            if last not in cand[3] or cand[2] in group["reported"]:
                continue
            chain = [cand]
            cur_idx = idx
            ok = True
            for step_no in range(last - 1, -1, -1):
                found = None
                for j in range(cur_idx - 1, -1, -1):
                    e = entries[j]
                    if e[0] < cand[0] - window:
                        break
                    if step_no in e[3]:
                        found = j
                        break
                if found is None:
                    ok = False
                    break
                chain.append(entries[found])
                cur_idx = found
            if ok:
                group["reported"].add(cand[2])
                for e in reversed(chain):
                    if e[2] not in evidence:
                        evidence.append(e[2])
        if evidence:
            return MATCH, evidence[:MAX_EVIDENCE]
        return NO_MATCH, []


class _Duplicate(Exception):
    pass
