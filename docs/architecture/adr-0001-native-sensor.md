# ADR-0001: First-party EndpointSecurity system extension as the only macOS sensor

Status: accepted (v1.0 baseline). Requirements: REQ-PRD-007, REQ-EPT-002..024.

**Decision.** Hachiman owns its sensor: a Swift EndpointSecurity system extension
(`Apps/HachimanSensorExtension`, `HachimanSensor`) using notify-only events. It
runs as root with the restricted ES entitlement and mandatory Full Disk Access.
No third-party EDR, log tailing or kernel extension is used. The replay adapter
(`HachimanSensorReplay`) is linked only into tests.

**Consequences.** A release needs Apple's entitlement, signing and FDA approval (M0).
The extension's root code does only projection and fixed exec-only hashing: there
is no arbitrary path, hash or shell RPC. Field access is gated by message version
against the installed SDK headers. Coverage gaps (kernel `seq_num`/`global_seq_num`
drops, overflow, IPC loss) are counted, and loss is never reported as "no activity".
