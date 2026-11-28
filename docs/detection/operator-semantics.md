# Rule operator semantics (normative, AST v1)

This document is the contract for both evaluators: the Python reference
(`rules/compiler/hachiman_rules/evaluator.py`) and Swift (`HachimanRules`).
Shared golden vectors in `rules/fixtures/golden/` are executed by both; CI
blocks any divergence (REQ-DET-002/003).

## Values

- Value types: `string`, `int` (signed 64-bit), `bool`, `null`. Floats are
  not allowed in rules. JSON `true` is never an int and `1` is never a bool.
- A field is resolved by its dotted path in the canonical event object.
  Missing or `null` gives **unknown**.
- Every field a rule references must be in `rules/schema/fields.json`, with the
  declared type. Any other field is a compile error (REQ-DET-004).

## Three-valued logic

Each predicate evaluates to `true`, `false` or `unknown`.

| Operator | Semantics |
|---|---|
| `all` | false if any child is false; else unknown if any child is unknown; else true. Empty list is rejected. |
| `any` | true if any child is true; else unknown if any child is unknown; else false. Empty list is rejected. |
| `not` | true↔false; unknown stays unknown. |

A rule matches only when its predicate is `true`.

## Leaf operators `{field, op, value[, case_insensitive]}`

If the field value is unknown, the result is unknown, except for `exists`.
If the field value's runtime type differs from the operand type (data does not
match the registry), the result is `false`. There is no coercion.

| op | Operand | true when |
|---|---|---|
| `eq` | scalar | value == operand |
| `in` | non-empty list of scalars of one type (≤ 10,000) | value is a member |
| `prefix` / `suffix` | string | string starts/ends with operand |
| `contains` | string (≤ 256 code points) | operand is a substring; a field value longer than 8,192 code points gives unknown (bounded) |
| `gt` `gte` `lt` `lte` | int | integer comparison |
| `exists` | `true` or `false` | (value is non-null) == operand; never unknown |

String comparison: NFC-normalise both sides, then compare Unicode scalar
sequences. Matching is case-sensitive. With `case_insensitive: true`, ASCII
`A–Z` is folded to `a–z` on both sides after NFC; other characters are not
folded, which keeps the two languages deterministic. Allowed only on string ops.

## Ancestor predicate `{ancestor: {max_depth, match}}`

The evaluation input carries `ancestry: {chain: [process...], complete: bool}`,
nearest parent first. `match` is evaluated against `{process: node}` for nodes
`1..max_depth` (1 ≤ max_depth ≤ 32). The result is true if any node is true.
Otherwise it is unknown if any node is unknown, or if the chain is incomplete and
shorter than `max_depth`. Otherwise false. A missing parent is never invented.

## Time

`occurred_at` must be `YYYY-MM-DDTHH:MM:SS[.f{1,9}]Z` (UTC, `Z` only). It is
parsed to integer microseconds since the Unix epoch, truncating extra digits.
Any other form is invalid. Inside a correlation, an event with an invalid time
gives unknown.

## Correlation (rule level, optional)

`correlation.type`:

- `count`: `{window_seconds, threshold, group_by[], distinct?}`. An event
  enters the state when the predicate is true and every `group_by` field (and
  `distinct`, when present) is known. The rule fires for the new event if some
  window `[s, s+W]` (inclusive) whose start `s` is an entry time contains that
  event and ≥ `threshold` distinct keys (the `distinct` field value, or
  event_id). The earliest such `s` is chosen. Evidence is the entries in that
  window, sorted by `(time, event_id)`, one per distinct key (first
  occurrence), capped at 50.
- `sequence`: `{window_seconds, group_by[], steps[predicate...]}` (2–8 steps).
  Each event is tested against every step. A chain is events `e1..en` matching
  steps `1..n` with `(t,id)` strictly increasing and `tn − t1 ≤ W`. After each
  insertion, every step-n candidate L in the group (in `(t,id)` order) is
  checked by choosing, backwards, the latest predecessor for each step. Each L
  fires at most once. The output is attributed to the arriving event and lists
  evidence for each newly completed chain.

Ordering is `(occurred_at_us, event_id)`; ties break by event ID (byte order
of the UTF-8 string). State is pruned to entries with time
≥ `max_time − W`. An event older than that bound is **late**: it is counted
and ignored (unknown result). Caps: 1,024 entries per group and 4,096 groups
per rule. On overflow the oldest group is evicted, counted, and the event
result is unknown (coverage loss, never a silent match).

Per-event outcome for a correlated rule: `match` if it fired, `unknown` if the
predicate was unknown, a key field was unknown, or the event was late or
overflowed; otherwise `no_match`.

## Limits

Rule document ≤ 256 KiB; ≤ 512 predicate nodes; nesting depth ≤ 16;
`dedup_window_seconds` 60–86,400; correlation window 1–86,400 s.
