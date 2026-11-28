# ADR-0004: Local-first detection; the cloud is an optional control plane

Status: accepted. Requirements: REQ-PRD-001/004, REQ-ARC-004, REQ-DET-009, REQ-CLD-021.

The daemon detects, deduplicates and stores locally whether or not the device is
enrolled or connected. Only bounded, redacted, allowlisted alert snapshots are
uploaded (`UploadSnapshot`, NFR-08 canary test). Fleet correlation runs only on
uploaded alerts, never on raw telemetry, and never enforces anything remotely.
Device-reported times are untrusted: liveness and FDA freshness come from server
receipt times, with FDA freshness capped at 300 s.
