# M0 feasibility gates: not yet verified

Nothing in this repository has been signed, notarised, approved by Apple,
deployed to Cloudflare, or run on a stock Mac with a live sensor. Per spec
§11.1, a planned test, simulator or document is never a pass. Each gate below
blocks the affected platform or profile until its evidence is recorded in an ADR.

## macOS (blocks the Mac release)
- [ ] Apple grants `com.apple.developer.endpoint-security.client`; the signed extension activates on stock macOS 26.0 and the latest 26.x (REQ-EPT-023).
- [ ] SEC-FDA-004: time FDA removal (System Settings and MDM). Confirm the fresh-client probe in `HachimanSensorExtension/main.swift` (≤240 s cadence) detects revocation within 300 s + 2 s, and that NOT_PERMITTED is the observed result. Measure reconnect impact (REQ-EPT-020).
- [ ] Validate `ESProjection` against real messages: version gates, `seq_num`/`global_seq_num` behaviour, BTM/XProtect/Gatekeeper/TCC field contents (REQ-EPT-005a).
- [ ] Self-muting with `es_mute_process_events` for verified daemon/sensor tokens; WAL churn, restart and token reuse; external writes to the DB stay visible (REQ-EPT-008a, NFR-20). The daemon must also pass its live audit token to the sensor over authenticated XPC; that registration message is not implemented yet.
- [ ] Privileged hashing on protected home paths, latency/coverage budgets, sealed-volume skip (`MNT_SNAPSHOT` + read-only `/`) on real hosts (NFR-21).
- [ ] Workload measurements: idle, Xcode, make -j, npm/pip/brew, coding agents → EPS, loss, CPU/RSS, DB/WAL growth, effective retention (NFR-17). The retention caps (7 d / 1 GiB) are provisional.
- [ ] Installer: `_hachiman` service account, private 0700 directories, launchd `UserName`, cold boot before login, credential access, upgrade, uninstall that deactivates the extension (REQ-EPT-030..034, NFR-22).
- [ ] Render the MDM templates with the release Team ID (`scripts/render_profiles.py`) and deploy them through an authorised MDM.

## iOS (blocks the iOS release only)
- [ ] Physical stock iPhone: Share-extension URL checks, posture, Keychain storage, background behaviour and battery (REQ-EPT-041, NFR-15).
- [ ] App Review: listing, screenshots and privacy labels match actual capabilities (NFR-23). No managed network provider ships until it is separately approved.

## Cloud (blocks the affected profile)
- [ ] Python Worker runtime: confirm the request body/header accessors and the `Response(status=...)` keyword used in `cloud/src/entry.py`, and that `MigrationRunner` file loading works in the Pyodide bundle. The Python Workers docs don't show these APIs.
- [ ] Deployed D1 through Pyloquent 0.5.1: migrations and tracking, native batch atomicity (including a >50-statement batch on Free), bound-parameter counts, quota accounting (REQ-CLD-005/015/016).
- [ ] CPU P95/P99 on Free and Paid, a 24-hour nominal soak, and overload/fault tests (REQ-CAP-012, NFR-07/18).
- [ ] Configure Cloudflare Access so only `/api/v1/devices/enrol` and `/api/v1/device/*` bypass Access, with device authentication enforced in the Worker.

## Not implemented in this baseline (tracked, not hidden)
- Daemon → cloud sync loop wiring (the `HachimanSync` client, retry policy and outbox primitives exist and are tested; the scheduler that drives them is not wired into `hachimand`).
- Daemon-side policy activation loop (the chain verifier is tested; fetch and activation scheduling are not wired).
- Local rule enable/disable, hunting queries and suppressions in the UI protocol (they return "not available").
- iOS local alert persistence (checks are held in memory) and enrolment UI.
- EXEC-002, PERS-002, DEV-004, FILE-001 (P1), CRED-001 (P1) and NET-001 rules (they need M0 coverage data).
