# ADR-0007: XPC trust model

Status: accepted. Requirements: REQ-ARC-001/002, REQ-EPT-030..034, NFR-09/20.

**Services.** The daemon's launchd job (`/Library/LaunchDaemons`, root-installed)
registers two system-domain Mach services: `uk.co.avltree9798.hachiman.daemon.sensor` (sensor
only) and `uk.co.avltree9798.hachiman.daemon.ui` (app and CLI only).

**Both directions are authenticated.**
- Server side: `DaemonXPCService` sets a per-connection code-signing requirement
  (Apple anchor + exact identifier + our Team ID). The OS evaluates it against
  the peer's audit token for every message.
- Client side: the app, CLI and sensor connect only through
  `XPCClientConfiguration`, which (1) uses `.privileged` lookup, so only
  root-installed system-domain services resolve and a per-user LaunchAgent
  cannot squat the names, and (2) pins the daemon with
  `setCodeSigningRequirement` (identifier `uk.co.avltree9798.hachiman.daemon`).
- No valid build-time Team ID means no connection, on every side (fail closed).

**Authorisation is separate from authentication.** Methods are allowlisted
(`UIRequest`). Changes need an `admin`-group user and reads need an authorised
user. Both are decided from the connection's `effectiveUserIdentifier`, never
from message content. Payloads are a single bounded `Data` parsed by
`StrictJSON`; no object graph is decoded.

**Release obligations.**
- Set `HachimanTeamID` in the app and extension Info.plists and in
  `endpoint/Config/Embedded/{cli,daemon}-Info.plist`. The CLI and daemon embed it
  in `__TEXT,__info_plist`.
- Codesign with identifiers `uk.co.avltree9798.hachiman.app`, `uk.co.avltree9798.hachiman.ctl`,
  `uk.co.avltree9798.hachiman.daemon` and `uk.co.avltree9798.hachiman.sensor`, with hardened runtime and
  without `get-task-allow`.

**Known limits.** Root can bypass all of this (out of scope by threat model).
Daemon-side work per sensor message is not yet rate-limited; only the signed
sensor can connect.
