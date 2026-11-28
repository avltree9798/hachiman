# ADR-0002: Swift-only endpoint; Python only in CI and cloud

Status: accepted. Requirements: REQ-PRD-007, REQ-DET-002/003, REQ-CLD-003.

The endpoint has no Python runtime. The YAML compiler (`rules/compiler`) runs in
CI and emits a canonical JSON AST. Swift (`HachimanRules`) and Python (the
reference evaluator, also vendored byte-for-byte into the Worker) evaluate the
same AST, and they are kept in lockstep by hand-authored golden vectors
(`rules/fixtures/golden/*`) that CI runs in both languages.
