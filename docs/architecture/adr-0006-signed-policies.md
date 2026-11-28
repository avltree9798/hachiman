# ADR-0006: Signed data-only updates with permanent history and root-signed epochs

Status: accepted. Requirements: UPD-001..005, REQ-UPD-001/002.

Envelopes sign exact payload bytes with Ed25519, so no canonicalisation is needed
to verify. Each channel/scope has a monotonic `(epoch, sequence, digest)`
high-water mark: sequence advances by exactly one with a predecessor link, a
same-digest replay is idempotent, and conflicts, gaps, old epochs, huge sequences
and wrong scopes are rejected. Offline root keys sign transitions to exactly the
next epoch and revoke old keys. Only the verified head is activated; an expired
intermediate manifest is still valid chain evidence. Swift and Python verifiers
share `rules/fixtures/policy/chain.json`. The server holds no signing keys.
