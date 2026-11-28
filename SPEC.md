# Hachiman Endpoint — Product and Engineering Specification

**Status:** Frozen v1.0 implementation baseline; M0 validation pending · **Version:** 1.0 · **Date:** 2026-11-27

This specification defines an open-source, unified macOS-native EDR and iOS Security Companion platform focused on developer workstations, software supply chains and AI-assisted development. It is a build contract, not a claim that the software has been implemented, deployed, tested, notarised or approved by Apple. MUST, SHOULD and MAY indicate mandatory, recommended and optional requirements. P0 = MVP; P1 = next release; P2 = research/future. Requirements are identified by stable IDs; imperative and mandatory statements within each identified requirement are binding. NFRs are measurable acceptance gates. Freeze this baseline; subsequent changes require a reviewed ADR, updated requirements and tests, not speculative expansion.

## 1. Product definition

### 1.1 Goals

- **REQ-PRD-001** — Provide actionable, explainable endpoint detections and an investigation timeline without mandatory cloud connectivity.
- **REQ-PRD-002** — Provide a self-hostable, optional fleet dashboard supporting Cloudflare Workers Free for evaluation/personal installations and Workers Paid for operational fleets.
- **REQ-PRD-003** — Detect suspicious execution, persistence and developer-tool activity, including activity attributable to AI coding agents when evidence supports attribution.
- **REQ-PRD-004** — Keep full telemetry local by default; upload selected, redacted evidence only with explicit enrolment.
- **REQ-PRD-005** — Maintain a trustworthy, independently auditable codebase with reproducible detection tests and transparent coverage limitations.

### 1.2 Users and use cases

| Persona | Use case |
|---|---|
| Individual developer | Investigate suspicious package installs, processes and persistence locally. |
| Security engineer | Search execution history, inspect process ancestry, develop detection rules and export evidence. |
| Small organisation | Monitor enrolled Mac health and alerts from a private web dashboard. |
| Contributor | Add replayable rules or sensor adapters without changing core security boundaries. |

### 1.3 Non-goals

**REQ-PRD-006** — No claim of equivalence to commercial EDR; no kernel extension, offensive tooling, covert surveillance, mandatory SaaS, automatic collection of prompts or source code, automatic destructive response, full packet capture or enterprise compliance certification. No conventional iOS EDR, system-wide process inspection on iOS, TLS interception, jailbreak requirement or mandatory MDM. iOS Security Companion is a P0 programme deliverable with capability-dependent checks; unsupported capabilities must be labelled. Mac and iOS releases have independent approval gates; the combined-platform milestone is complete only after both ship. No multi-tenant public SaaS in MVP: one installation per organisation or individual. No cloud deployment is assumed to have occurred.

### 1.4 Baseline decisions

| Area | Choice |
|---|---|
| Project name | Hachiman Endpoint (八幡), named after the Japanese guardian deity associated with warriors; provisional pending trademark and package identifier checks |
| Licence | Apache-2.0 for original code; audit dependencies and rule licences separately |
| macOS | macOS 26.0 (Tahoe) or later; Apple Silicon first; Intel support only after explicit testing; no pre-26 compatibility (deliberate product choice, not an ES API requirement: listed security events exist by 15.4; excludes Sequoia users) |
| iOS | iOS 26.0 or later; physical iPhone testing, stock OS, approved distribution; supervised and personal modes explicitly distinguished |
| Endpoint | Swift 6.2 or later, Swift 6 language mode with strict concurrency; Swift Concurrency, Foundation, launchd; Xcode 26 or later |
| UI | SwiftUI, native menu bar and main window |
| Local database | GRDB.swift over SQLite; no Python runtime on endpoint |
| Cloud runtime | Cloudflare Python Workers, FastAPI subject to CPU benchmark; Free and Workers Paid profiles |
| Cloud DB | D1; exclusively Pyloquent for database interactions, migrations and tests |
| Web UI | React, TypeScript, Tailwind; Workers Static Assets |
| Local crypto | CryptoKit; macOS daemon private credential file (section 4.6); iOS Keychain Services |
| Deployment | Wrangler/official Python Workers tooling; GitHub Actions |
| Sensor | First-party Swift EndpointSecurity system extension P0; Apple entitlement and mandatory sensor-only Full Disk Access (FDA) required; no FDA-less protection mode |
| AI | Optional local Core ML or separately approved local inference adapter P2 |

**REQ-PRD-007** — **Independence requirement (mandatory):** Hachiman MUST own its endpoint sensor, event collection, normalisation, detection, investigation and response implementation. No third-party EDR, sensor, log forwarder or security agent is a runtime, build, test or distribution prerequisite. Do not embed, fork or wrap Santa, osquery, Wazuh or Objective-See. Apple system APIs and general-purpose reviewed libraries (e.g. GRDB) are allowed. Synthetic fixtures are test-only and cannot satisfy real-sensor release gates.

## 2. Scope and releases

| Capability | P0 | P1 | P2 |
|---|---|---|---|
| Native EndpointSecurity collection and health | Required | Expand event coverage | Additional native telemetry |
| Process graph, file/persistence evidence | Required where supported | Enhanced correlation | Native sensor enrichment |
| Local rules and alerts | Required | Custom rule editor and packs | Local ML triage |
| Local SwiftUI investigation | Required | Advanced hunting | — |
| iOS Security Companion | Required programme deliverable, independent release: posture, explicit URL checks, local alerts, signed updates; managed filtering only when approved | Expanded managed-device coverage | Additional supported APIs |
| Cloudflare fleet UI | Required, optional enrolment for both platforms | RBAC enhancements | — |
| Fleet correlation | Required: bounded alert/IOC correlation | Statistical anomaly detection | Advanced analytics |
| Remote policy | Signed rule bundles, opt-in | Approval workflow | Managed rollout rings |
| Response | Manual guidance, local acknowledgement | Validated local user-approved containment | Native execution prevention after separate safety gate |
| Network visibility | Capability-gated native NetworkExtension; personal iOS explicit URL checks only; managed filtering and macOS network visibility only where validated | Expanded flow visibility | Further coverage |
| Remote shell / arbitrary execution | Excluded | Excluded | Excluded |

## 3. System architecture and trust boundaries

```mermaid
flowchart TD
  S[First-party Swift ES system extension] -->|authenticated XPC; bounded event batches| A[Swift non-root launch daemon]
  A --> N[Normaliser and correlation]
  N --> L[(Local SQLite via GRDB)]
  N --> R[Rule evaluator]
  R --> L
  A <-->|authenticated XPC| U[SwiftUI app]
  I[iOS Swift app and approved network providers] --> J[Shared Swift rules and local mobile store]
  J -->|TLS + scoped device credential| W
  W -->|signed policy manifest| J
  A --> O[Persistent upload outbox]
  O -->|TLS + scoped device credential| W[Python Worker API]
  W --> C[Bounded fleet correlation]
  C --> P[Pyloquent repositories]
  W --> P
  P --> D[(Cloudflare D1)]
  B[Browser dashboard] -->|OIDC / Access identity| W
  W -->|signed policy manifest| A
```

- **REQ-ARC-001** — The first-party EndpointSecurity system extension and Hachiman daemon are separate signed processes with distinct privileges (root sensor, dedicated non-root daemon; section 4.6). Only the extension holds the EndpointSecurity client entitlement and requires Full Disk Access (FDA); the daemon, UI, CLI and optional network provider do not require FDA by default (SEC-FDA-001). The containing app activates/deactivates the extension through SystemExtensions; the daemon owns persistence and detection. Authenticate both peers of the sensor IPC channel and surface disconnection or loss. No third-party security agent or inherited entitlement.
- **REQ-ARC-002** — On macOS the daemon is the authoritative event writer, detector and sync client. On iOS the first-party app and approved extensions evaluate permitted events locally, with authenticated OS-managed data sharing and no persistent daemon assumption. UI is unprivileged and uses a versioned, allowlisted XPC protocol; it never writes directly to local storage.
- **REQ-ARC-003** — All cloud application DB access is mediated by Pyloquent. Browser and agent cannot access D1 directly.
- **REQ-ARC-004** — Dashboard is an optional control plane, not the enforcement authority for local safety. Loss of network, quota or cloud credentials must not stop local collection or detection.
- **REQ-ARC-005** — Device timestamps, telemetry and cloud-submitted evidence are untrusted input. A compromised host can forge or suppress its own data; never treat endpoint evidence as proof of absence of compromise.

## 4. Endpoint implementation

### 4.1 Swift module layout

| Module | Responsibility |
|---|---|
| HachimanDomain | Codable domain types, typed IDs, schema versions, errors |
| HachimanSensor | Native EndpointSecurity client, event projection, sequence-gap accounting, capability reporting, test-only replay adapter |
| HachimanSensorExtension | First-party signed Swift system extension target; sensor lifecycle and authenticated IPC |
| HachimanNormalizer | Schema translation, validation, redaction, deduplication |
| HachimanCorrelation | Process identity, ancestry, bounded time-window state |
| HachimanRules | Typed canonical AST decoder, evaluator and rule catalogue |
| HachimanStore | GRDB migrations, repositories, indexes, retention, outbox |
| HachimanSync | URLSession, enrolment, retry, credential lifecycle |
| HachimanPolicy | Signature checks, version monotonicity, policy activation |
| HachimanDaemon | Lifecycle, launchd, XPC, operational health |
| HachimanApp | SwiftUI local dashboard |
| HachimanCLI | Local status, diagnostics, rule replay, redacted export |
| HachimanCrypto | Signature verification, digest and key lifecycle primitives |
| HachimanThreatIntel | Signed IOC/advisory packs, local matching and expiry |
| HachimanPosture | Platform-specific public API posture checks |
| HachimanNetwork | Capability interfaces for approved platform-specific network adapters |
| HachimanMobileApp | iOS SwiftUI app, explicit URL checks, posture, alert UI and sync |
| HachimanNetworkProvider | Capability-specific iOS/macOS extension targets; disabled unless validated |

**REQ-EPT-001** — Use Swift actors for mutable correlation state and database coordination; use bounded asynchronous queues; avoid unstructured tasks in critical paths. Validate Sendable conformance. No blocking UI-thread work. No privileged operation initiated solely by a UI-provided path or identifier.

### 4.2 Native EndpointSecurity sensor contract (P0)

**REQ-EPT-002** — The sole production macOS process/file event sensor is a first-party Swift system extension using Apple's EndpointSecurity framework. No external telemetry agent, log-tail adapter or entitlement workaround. `SensorAdapter` exposes start/stop, bounded asynchronous event delivery, capabilities, session identity, sequence counters and health. The deterministic replay adapter is compiled into test/diagnostic targets only, never substituted for live protection.

- **REQ-EPT-003** — Activate the extension using the containing app and documented SystemExtensions APIs. Require the restricted `com.apple.developer.endpoint-security.client` entitlement, appropriate hosting-app installation entitlement, signing/provisioning, user or authorised MDM approval, and Full Disk Access for the sensor. Handle pending approval, denial, upgrade/replacement and removal explicitly. Do not disable SIP, Gatekeeper or other OS protections.
- **REQ-EPT-004** — Create the ES client with `es_new_client`; subscribe via `es_subscribe`. Check all result codes, publish active subscription set, and release resources cleanly on shutdown. Use notification-only events in P0; no `AUTH` subscription in the initial production release. No custom kernel extension.
- **REQ-EPT-005** — Minimum P0 subscriptions: `ES_EVENT_TYPE_NOTIFY_EXEC`, `ES_EVENT_TYPE_NOTIFY_FORK`, `ES_EVENT_TYPE_NOTIFY_EXIT`. Add verified notification coverage for create, rename, unlink and write/modified-close on supported OS versions, with documented scope/volume and explicit capability flags. Subscribe to native BTM launch-item add/remove and XProtect malware detected/remediated (macOS 13.0+), Gatekeeper user override (15.0+), and TCC modify (15.4+). Use corresponding `ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD`, `_REMOVE`, `ES_EVENT_TYPE_NOTIFY_XP_MALWARE_DETECTED`, `_REMEDIATED`, `ES_EVENT_TYPE_NOTIFY_GATEKEEPER_USER_OVERRIDE` and `ES_EVENT_TYPE_NOTIFY_TCC_MODIFY` constants (expand abbreviated names in code). All listed native security events are mandatory baseline subscriptions on macOS 26; no legacy OS compatibility branches are required for these events.
- **REQ-EPT-005a** — Guard message versions/layout and availability of any subsequently introduced APIs, check subscription results and expose actual coverage. Inventory is supplementary for pre-existing or unobserved state, not primary persistence telemetry. Validate against the installed Xcode SDK headers and stock macOS 26.0 and latest supported 26.x hosts at M0. Do not assume every access or write is observable; no private file contents by default.
- **REQ-EPT-006** — Project ES C message fields into immutable, owned Swift values inside the callback, or explicitly retain/release using Apple's lifetime APIs before asynchronous processing. Never pass borrowed pointers across actors or XPC. Validate message version before accessing versioned fields and decode length-delimited string tokens with bounds. No blocking database, IPC, filesystem hashing, network or model calls in the callback.
- **REQ-EPT-007** — Use a bounded sensor-side queue, bounded IPC batches with session ID and sequence range, and acknowledgements only after durable daemon commit. Limit in-flight batches; retry unacknowledged batches within the live session. On overflow or process death, record a gap/degraded state. ES is a live stream, not a durable log; events missed during outage cannot be reconstructed or promised replay. Distinguish sensor/daemon disconnect from no activity.
- **REQ-EPT-008** — Track supported `seq_num` (per event type) and `global_seq_num` (client-wide) for kernel drop detection; reset baselines on new client sessions. Track application-side drops independently, including IPC failures, overflow and decode rejection. Emit coverage and health events with explicit gaps rather than silently claiming complete monitoring. Avoid broad muting.
- **REQ-EPT-008a** — Mandatory narrow self-event exception: mute verified Hachiman sensor/daemon process audit tokens for high-volume write/modified-close and related self-generated file events using supported event-scoped ES muting (e.g. `es_mute_process_events`); register each process instance before enabling bulk writes where feasible, refresh after restart, and verify signing identity and audit token via authenticated IPC. If a verified immutable installed executable path is required, use exact source executable path with event-scoped muting, never a broad target directory or a user-writable path. Do not mute arbitrary child processes, exec, security notifications or external actors modifying Hachiman files. Suppress own-write feedback before enqueue/persistence as a secondary guard; never persist a new raw event in response to the same self-write. Publish the blind spot: malicious writes performed inside a compromised muted Hachiman process may not be visible for muted event types. Test daemon/SQLite/WAL churn, restarts, token reuse, external writes to the same DB, and lost/misconfigured muting; count suppression separately from loss. If muting cannot be verified, flag degraded mode and use bounded pre-persistence self-filtering.
- **REQ-EPT-009** — Use boot identity, sensor session UUID and a monotonically assigned event ordinal to derive stable IDs across IPC retries; preserve IDs in replay fixtures. Use native process audit token/PID version and start time where available to disambiguate PID reuse. Handle missing ancestry at initial connection or after gaps; never fabricate parent identities. Capture the exec target’s native CDHash and signing flags (not the pre-exec actor’s identity); code-directory hash is not file SHA-256. SHA-256 enrichment is a mandatory sensor capability in P0, subject to bounded resources and identity checks in section 4.2.1. Report unavailable hashes explicitly.
- **REQ-EPT-010** — Expose extension installed/approved/running, ES connection result, permission state, last observed event, subscription set, client reconnects, event throughput, per-class gaps and queue usage. A missing entitlement or missing, revoked or unverifiable Full Disk Access is a blocking protection state (section 4.2.2), not healthy or merely degraded monitoring. Publish a versioned coverage matrix for every supported macOS release.

### 4.2.1 Privileged executable identity enrichment (P0)

- **REQ-EPT-011** — For each in-scope native exec notification, the privileged first-party extension captures the exec target’s executable metadata, CDHash, code-signing flags, process identity and stable event ID. Copy path and stat values into owned data. Preserve native executable identity separately from interpreter/script identity. CDHash is a typed 20-byte CodeDirectory digest (40 hex characters), not a SHA-256 file digest; absent/invalid/all-zero values are unknown. Ad-hoc signing is not a trust verdict. Universal binaries may have different CDHashes per architecture; do not claim a CDHash identifies every byte or the content of a script. Public IOC feeds rarely provide CDHashes; expect primarily sample-derived, provenance-reviewed indicators and do not count support for the algorithm as demonstrated detection coverage.
- **REQ-EPT-012** — The extension, not the non-root daemon, performs SHA-256 enrichment of eligible executables observed in exec events, including executables in protected user locations to the extent permitted by its FDA and filesystem access. Skip routine SHA-256 hashing only when both the native Apple platform-binary identity and the executable’s sealed system volume placement are verified.
- **REQ-EPT-012a** — Never use path prefixes such as `/usr/bin` or `/System` alone, or assume every platform binary is on the sealed volume. If identity or volume provenance is unknown, apply the normal bounded hashing policy. Preserve execution telemetry, native CDHash evaluation and behavioural rules for skipped binaries. Report `skipped_platform_binary` separately from inaccessible/unverified hashes; this is an explicit SHA-256 coverage exclusion, not an assertion that platform tools cannot be abused. This is an automatic, fixed exec-event-only operation: no daemon/UI/remote arbitrary path or hash RPC. Never read script contents, source files, credentials, or unrelated files just because an interpreter executes. Script/package-source hashing would require a separate opt-in reviewed capability; report coverage limits for interpreted payloads.
- **REQ-EPT-013** — Hash off the ES callback on a dedicated bounded worker queue; emit the initial event immediately. Deduplicate queued jobs and use a bounded LRU cache keyed by filesystem device, inode, high-resolution modification time, change time and size (plus generation where available). Cache only verified results; invalidate on known file changes and reject stale identity.
- **REQ-EPT-013a** — Limit concurrent file descriptors, bytes, wall time, queue depth and file size; tune on real workloads at M0. Read fixed-size chunks via a read-only nonblocking/no-follow open, verify regular-file type, compare descriptor stat to event metadata before reading and after hashing, reject changed/replaced/unlinked or inaccessible paths and unsupported filesystem identities. Reject symlink traversal or resolve via an independently validated, identity-checked mechanism; do not follow attacker-supplied paths outside the observed file. Never claim this post-exec hash is an atomic measurement of the exact executed bytes; races may remain. If the file cannot be verified, report unknown rather than a misleading digest. Never use a cache hit as a substitute for current identity validation; test replacement races and cache invalidation.
- **REQ-EPT-014** — Emit a typed `process.hash_enrichment` linked to the original exec event and process instance, with digest, provenance, observed identity, status and reason. The daemon accepts enrichment only from authenticated sensor IPC, joins it idempotently to the original event, and reevaluates hash-dependent rules within bounded state; if evidence arrives after expiry record a coverage gap, not a negative verdict. Match native CDHash immediately when valid; SHA-256 may arrive later and enrich the same alert rather than create a second. No file content crosses IPC or leaves device.
- **REQ-EPT-015** — Publish eligible jobs, verified platform-binary skips, cache hit rate, queue saturation, timeouts, identity mismatch, permission failures and hash coverage by workload. Test platform-identity and sealed-volume checks, including unknown provenance and non-platform executables under misleading paths. Test protected home paths, native dependencies, interpreted npm/Python workloads, ad-hoc/Developer ID signed binaries, symlink replacement, inode reuse, concurrent mutation, huge files, process exit and daemon restart. M0 must establish actual access and latency before claiming protection. Privileged hashing is security-sensitive code and requires independent review.

### 4.2.2 Mandatory Full Disk Access and protection health (P0)

**SEC-FDA-001 — Mandatory Full Disk Access.** The macOS Endpoint Security system extension MUST have FDA before Hachiman reports active endpoint protection. FDA is a hard onboarding and runtime health prerequisite, not a user-selectable security policy. There is no supported FDA-less protection mode, no enrolment requirement for local monitoring and no cloud policy, administrative override or offline exception that waives FDA. This applies to macOS only; iOS uses its own platform permission model.

| Component | Privilege | FDA policy |
|---|---|---|
| HachimanSensorExtension | Root, restricted ES entitlement | Mandatory |
| HachimanDaemon | Dedicated non-root, non-admin account | Prohibited by default; no FDA dependency |
| HachimanApp / HachimanCLI | Unprivileged user process | Not required; do not request FDA |
| HachimanNetworkProvider (optional) | OS-managed extension, capability-specific privilege | Not required by default |

**REQ-EPT-016** — Any additional FDA grant requires a separate security architecture review and ADR; it MUST NOT silently become part of the baseline. FDA does not defeat SIP, Data Vault protections, all discretionary access restrictions or other OS security boundaries; even with FDA, inaccessible files and identity races remain explicit unknowns. Do not expand the approved exec-only hashing interface in section 4.2.1, read unrelated private content or collect additional data merely because FDA permits it.

**REQ-EPT-017** — **Onboarding and provisioning.** Present extension installation, system extension approval, FDA and live sensor verification as separate steps, with actionable remediation and explicit user/administrator consent. For personal Macs, guide the administrator to System Settings > Privacy & Security > Full Disk Access and the correct signed extension identity; permit retry/reconnect or required restart using documented mechanisms. Never silently grant FDA, edit the TCC database, use private APIs, disable SIP or bypass user/MDM approval. The installer may complete with setup pending, but the UI/CLI MUST NOT report protected until all checks pass.

**REQ-EPT-018** — Managed deployments MUST ship reviewed templates `hachiman-pppc.mobileconfig` (PPPC `com.apple.TCC.configuration-profile-policy`, `SystemPolicyAllFiles`) and `hachiman-system-extension.mobileconfig` (`com.apple.system-extension-policy`) for authorised compatible MDM delivery. Use the actual release Team ID, extension bundle ID and designated code requirement, narrowly scoped to Hachiman's signed extension; placeholders are not deployable grants. Do not promise manually installed profiles can grant FDA. MDM enrolment remains optional and no MDM service is part of Hachiman P0.

**REQ-EPT-019** — **Permission verification.** Verify on initial activation, restart, reconnect, signed extension replacement or upgrade. Check session liveness, subscription health and local verification age at least every 60 seconds. Distinguish `ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED`, `ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED`, privilege and other errors. Root status, a configuration profile, an idle stream, an arbitrary read denial or a previously established ES client are not proof of current FDA.

**SEC-FDA-004 — Predefined M0 revocation acceptance.** On stock macOS 26.0 and latest supported 26.x, independently time FDA removal in System Settings and via authorised MDM. Accept either documented/observed OS session invalidation with a fresh client failing permission verification, or an explicitly tested, supported fresh ES client creation/re-creation that detects revocation.

**SEC-FDA-004a** — The maximum age of positive FDA evidence is 300 seconds; repeat supported verification within that interval. M0 must demonstrate confirmed revocation or expired/unverifiable permission causes local `unprotected`/unknown status and critical HEALTH-001 within 300 seconds of removal plus ≤2 seconds for local processing. A live session by itself cannot refresh positive evidence. Test actual FDA revocation, not merely a simulated failure; a mechanism that always declares unknown does not pass the positive-grant and stable-operation tests.

**REQ-EPT-020** — If client re-creation is needed, validate the cadence, supported lifecycle, bounded retries, continuity and observable coverage gaps before adopting it; do not recreate every minute or generate an unbounded reconnect loop. Measure under build workloads; never hide events lost during re-creation. Do not use private APIs, TCC database inspection or intrusive file probes. If no supported method meets the predetermined bound with usable protection while granted, block the Mac release pending a reviewed architecture change. The bound is a target, not observed macOS behaviour; no promise of instantaneous revocation.

| Condition | Local protection status |
|---|---|
| Setup incomplete, extension pending approval or FDA missing | `unprotected` / setup required; distinct reason code |
| FDA revoked, unknown or validation stale | `unprotected`; critical health event |
| ES client stopped, mandatory subscription unavailable or sensor health unknown | `unprotected`; reason and last verified time |
| Required access/connection verified, but elevated event loss or hash coverage below validated threshold | `degraded`; affected capability and measured loss |
| Required access, subscriptions and pipeline healthy | `protected` (detection/monitoring only in P0, not active prevention) |
| Same healthy local state, cloud unreachable | `protected` locally, separate offline connectivity indicator |

**REQ-EPT-021** — The agent MUST transition promptly when it observes a required permission failure, generate a critical operational HEALTH-001 event on confirmed missing/revoked FDA or lost verification (deduplicate by failure episode, do not label it a malware detection), and persist/sync status and reason when possible. Continue only safely available diagnostics, historical investigation, queued sync and any OS-permitted partial telemetry clearly marked incomplete; this is not a supported FDA-less protection mode. No attempt to bypass or re-grant FDA automatically. Acknowledgement, alert suppression or a remote policy cannot clear the underlying health state.

**REQ-EPT-022** — Restore active status only after explicit revalidation of FDA, extension approval, mandatory subscriptions, pipeline/IPC health and coverage; preserve the outage interval and disclose that lost events cannot be backfilled. On a completely stopped agent the cloud cannot receive a revocation alert: expire the last-known status and display stale/unknown rather than green. Local UI and CLI must likewise treat expired or missing health evidence as unprotected/unknown, not healthy. Show the last verified time and remediation guidance. Separate protection status, cloud connectivity and data freshness; P0 copy must accurately describe detection coverage rather than promise prevention or immunity.

### 4.3 Entitlement and prevention gates

**REQ-EPT-023** — M0 MUST request Apple's Endpoint Security entitlement and obtain a working, correctly signed Swift ES system extension on stock macOS with required approvals and Full Disk Access. Validate SEC-FDA-001 onboarding, runtime verification, denial, revocation, recovery and MDM profile deployment as well as real event delivery and loss accounting. Until this succeeds, replay-based development MAY proceed but cannot be described as operational EDR or released as an MVP. No fallback to another EDR or system security bypass. Apple approval is outside project control; refusal or delay blocks production release.

**REQ-EPT-024** — P1/P2 macOS active response and separately validated NetworkExtension are separate capabilities, not implied by ES notification coverage. Before subscribing to any authorisation events, define an explicit response matrix, use the appropriate ES response API, honour each message deadline, keep decisions deterministic and bounded, and validate cache behaviour. Never call cloud, DB or AI from authorisation callbacks. Default to allowing operations on internal error/timeout risk, with a health alert; validate exactly-once responses and safe recovery. Prevention requires independent review and local opt-in. Network visibility/containment requires separately approved and tested NetworkExtension capabilities; no network-flow coverage is claimed from ES alone.

### 4.4 Normalised event contract v1

**REQ-EPT-025** — Canonical JSON representation; timestamps UTC RFC3339 with fractional seconds; IDs UUID strings. Persist `occurred_at` and `observed_at`; use monotonic clocks for in-process windows. Unknown values are null, not guessed. Schema version mandatory; unknown additive fields tolerated; unknown major versions rejected with observable errors.

| Field | Type / meaning |
|---|---|
| event_id | Stable event ID, derived from boot/session/ordinal or persisted fixture ID |
| schema_version | Integer, initially 1 |
| platform | macos / ios |
| source | native_es / inventory / mobile_posture / user_url_check / approved_network_provider / replay (test only) |
| kind | process.exec, process.fork, process.exit, process.hash_enrichment, file.write, file.rename, file.access, persistence.observed, persistence.add, persistence.remove, security.xprotect_detected, security.xprotect_remediated, security.gatekeeper_override, security.tcc_modify, etc. |
| device_id, boot_id | Device UUID and boot identity when available |
| occurred_at, observed_at | Event and ingestion time |
| process | PID, start time or unique process token, parent identity, executable path, signing ID, team ID, signing flags, UID where available |
| process.cdhash | Nullable typed native 20-byte CodeDirectory hash; provenance and validity from exec target; never a file SHA-256 |
| process.sha256 | Nullable verified file SHA-256 (64 lowercase hex characters), associated with observed executable identity; may arrive asynchronously |
| enrichment | Source exec event ID, process instance ID, file identity, algorithm, status (pending/verified/unavailable/skipped_platform_binary), reason, observation timestamp and provenance; no file contents |
| context.package_ancestry | Nullable verified package-tool ancestry and evidence IDs; enrichment tag only, not an independent IOC alert |
| target | Optional typed file or other target, action and result |
| process.executable_basename | Derived from the observed executable path using deterministic basename extraction; null if absent |
| process.tool_family | Nullable enum npm/pip/brew/other recognised family; derive from a versioned identity mapping using executable path, signing or validated interpreter/script identity and ancestry; unknown stays null |
| context.tool_attribution | Source/provenance and confidence for derived tool identity; not a claim of malicious intent |
| persistence | Optional native BTM item ID/type, action, executable/URL, responsible identity where present; missing fields null |
| security | Optional typed XProtect verdict/remediation, Gatekeeper override or TCC modification metadata; minimise sensitive fields |
| context | Optional working directory, bounded arguments, tool attribution, provenance and confidence |
| flags | Coverage, redaction and quality markers |

**REQ-EPT-026** — Do not infer that a process belongs to an AI agent from executable name alone. Prefer verified ancestry, known tool identity and session evidence; label uncertain attribution. PID alone is not identity: use boot ID plus PID/start time or unique source token, otherwise mark ancestry ambiguous. No raw environment variables, file contents, API keys, tokens, credentials or prompts. Command-line capture disabled by default except explicitly allowlisted/redacted metadata; path/user information is redacted before upload.

### 4.5 Local persistence and lifecycle

**REQ-EPT-027** — Use a single daemon-owned GRDB DatabasePool, WAL, transactions and versioned migrations. Store under an appropriately permissioned application support directory, with private directory/file modes, no shared write access, and FileVault recommended. Do not claim SQLite itself encrypts data. Secrets live in the platform credential store defined in sections 4.6 and 4.7, not DB or logs. Use data minimisation rather than promising secure overwrite on APFS.

| Table | Purpose / key indexes |
|---|---|
| events | PK event_id; time, kind/time, process_id/time |
| processes | PK process_instance_id; parent and executable indexes |
| alerts | PK alert_id; status/time, rule_id/time, severity/time |
| alert_evidence | alert_id/event_id unique; bounded redacted snapshot |
| alert_occurrences | unique rule/device/original exec event; associated alert ID; bounded replay/enrichment horizon |
| alert_ioc_aliases | unique rule/device/typed IOC/time bucket; stable alert reference; bounded to alert retention |
| source_checkpoints | source/session ID, last durable batch/sequence and observed gaps |
| rules and policies | rule ID/version; signed bundle metadata |
| outbox | message_id unique; state/next_attempt; payload digest |
| health_counters | bounded per-period sensor and queue statistics |
| settings | typed, versioned local settings; never secrets |

**REQ-EPT-028** — Atomically commit events, derived alert/outbox state and checkpoint when practical; otherwise use replay-safe persisted processing status. Enforce foreign keys. Provisional raw event retention up to 7 days or 1 GiB logical budget, whichever comes first; M0 must measure sustained/burst event rates, encoded and actual DB/index/WAL bytes per event, available disk and observed retention, then publish validated caps and expected effective retention. No guarantee of seven days; alerts 30 days; outbox 7 days or 50 MiB. Expiry and cap enforcement must include WAL/disk headroom; implement checkpointing and bounded maintenance.

**REQ-EPT-029** — Evict oldest low-priority raw events before alerts; report loss; never silently discard pending critical alerts. If outbox reaches cap, suspend sync admissions and show a prominent warning while local detection continues. Allow authorised export before deletion. Restore after daemon crash and reboot.

### 4.6 Privilege and XPC

**REQ-EPT-030** — Use documented launchd/ServiceManagement installation mechanisms, Developer ID signing, hardened runtime, notarisation and explicit permissions. The ES extension runs with the privileges required by Apple and mandatory FDA (section 4.2.2); install a dedicated non-login, non-admin service account for the daemon using a reviewed installer and launchd UserName configuration. The daemon owns its private DB, outbox and service credentials; no root, FDA or ES entitlement. The UI is a separate unprivileged client; scope multi-user telemetry access to authorised administrators and explicitly authorised users.

**REQ-EPT-031** — The extension projects authorised ES metadata and performs the fixed automatic executable hashing defined in section 4.2.1; no general privileged file-read, hash or shell RPC. The extension/daemon split limits root code to sensor and narrow enrichment operations; untrusted rule processing, persistence, cloud requests and UI queries remain non-root. M0 must verify service-account provisioning, XPC peer identity, permissions, credential access across boot and unattended upgrades; failure blocks this topology and requires a reviewed ADR, not silently running the daemon as root.

**REQ-EPT-032** — **macOS service credential decision:** use a daemon-owned credential file in a private, installer-provisioned 0700 service directory, file mode 0600, on the local system volume. The non-login account has no assumed unlocked login keychain. Verify owner/group/mode and directory/descriptor identity, reject symlinks and unexpected links, write using exclusive temporary files and atomic replacement with appropriate durability, never expose via IPC, logs, diagnostics, command-line or environment. No interactive unlock at boot; rotate/revoke and remove on authorised uninstall.

**REQ-EPT-033** — Root and compromised service account can access the secret; FileVault is recommended for at-rest protection while powered off, not claimed as application-level encryption. M0 tests cold boot before any user login, upgrades, rotation/crash, permissions and other-user access denial. System Keychain is not a parallel fallback; a change requires an ADR and equivalent unattended-access tests. iOS uses Keychain with appropriate accessibility and access groups. Keep privileged code small; use no shell for parsing, filesystem actions or external execution. Authenticate XPC peer identity with supported code-signing/audit-token checks; validate user identity and authorisation per method.

**REQ-EPT-034** — Bound message sizes, reject unknown protocol versions and paths, and prevent symlink traversal. Separate read-only queries from privileged changes. No arbitrary command, path deletion or remote shell methods. Uninstall explicitly deactivates the first-party system extension, removes Hachiman services and offers data removal; do not alter unrelated security software.

### 4.7 iOS Security Companion (P0; independent release)

**REQ-EPT-035** — First-party Swift/SwiftUI app and Apple-approved extensions, no third-party MTD or VPN product. Shared Swift packages: HachimanDomain (contracts), HachimanRules (evaluation), HachimanCorrelation (bounded state where applicable), HachimanPolicy, HachimanSync, HachimanCrypto, HachimanThreatIntel and HachimanPosture. Platform targets: HachimanSensorExtension, HachimanDaemon and HachimanApp for macOS; HachimanMobileApp and capability-specific HachimanNetworkProvider for iOS. HachimanNetwork exposes platform-specific adapters behind a capability contract, not a promise of identical telemetry.

| Mode | P0 scope and constraints |
|---|---|
| Personal iPhone | P0: OS posture, explicit app/share-extension URL/domain checks, local signed IOC matching, local alerts, limited jailbreak heuristics, optional enrolment. No automatic system-wide network protection or background traffic monitoring. |
| Supervised/managed iPhone | Capability-gated optional P0: approved NetworkExtension content filter or DNS proxy only after M0 verification of the actual deployment and telemetry surfaces. Existing MDM may deploy profiles; no Hachiman MDM server required. If not approved, ship explicit-check/posture mode and label unsupported coverage. |
| Restricted/unavailable | Show actual capabilities, policy age, last check and permissions. Never equate no alerts with no threats. |

**REQ-EPT-036** — **P0 infrastructure decision:** exclude iOS 26 NEURLFilter entirely. It requires a PIR service, registered configuration in CloudKit Console and Apple-hosted OHTTP/Privacy Pass infrastructure for distribution, and automatic coverage is WebKit/URLSession rather than arbitrary traffic; other apps must integrate the verdict API themselves. Workers Paid does not resolve this dependency. Reconsider only in P2 with a separate infrastructure, privacy, approval and cost ADR. Do not implement a packet tunnel as a content-filter workaround, TLS interception, raw packet uploads or other-app process/file inspection.

**REQ-EPT-037** — A separately approved encrypted DNS configuration via NEDNSSettingsManager may be evaluated later: user enablement and a resolver are required; it is not a local DNS sensor and no resolver is included in P0. Personal P0 is explicitly user-initiated URL/domain reputation checking and OS-version posture, not continuous network protection. Public-facing personal-mode name: Hachiman Security Companion. Do not market it as antivirus, spyware scanning, real-time traffic monitoring, comprehensive vulnerability scanning or device-clean attestation. Use the MTD term only with explicit capability qualifiers in technical documentation; optional managed features may be described only for tested configurations.

**REQ-EPT-038** — No third-party MTD dependency.

**REQ-EPT-039** — Posture checks use public APIs and consented information only: OS version, supported local configuration signals, security-policy age and network protection status. Unknown values stay unknown. Signed advisory mappings distinguish outdated OS from confirmed applicable vulnerabilities. Jailbreak signals are non-invasive heuristics, not attestation or proof of a clean device. Never infer compromise merely from one ambiguous signal.

**REQ-EPT-040** — Mobile storage: GRDB in protected app container or narrowly scoped App Group if necessary; single writer per store, bounded extension handoff, atomic files or tested cross-process coordination, platform file protection, Keychain access groups with minimum scope. Separate device credentials per install. Do not share credentials with extensions unless necessary. App/extension lifecycle is OS-controlled: persist bounded alerts locally, sync on foreground and permitted background opportunities, use background URLSession where appropriate; no promise of fixed 15-minute heartbeat, constant background execution or immediate upload. Retain last verified signed rules offline; expose stale protection and delivery status. Respect user consent, existing VPN/filter configurations and explicit uninstall/revocation; do not silently replace them.

**REQ-EPT-041** — M0 validates signing, app/share-extension URL checks and posture on stock iPhones, background behaviour, battery and distribution feasibility; for optional providers also validate entitlements, supervision, resource limits and actual network visibility. M0 must review store listing, screenshots, privacy labels, user-facing claims and reviewer demo against Apple’s App Review Guidelines (particularly accurate metadata); submit a reviewable minimal build when available, not assume preapproval. macOS and iOS have independent release gates: native Mac detection may ship once Mac/shared gates pass even if iOS is awaiting approval; iOS may ship only with its own verified physical-device, distribution and copy gates.

**REQ-EPT-042** — The combined P0 programme is complete only when both are released. Optional managed providers require their own approval and demonstration. Do not remove the iOS deliverable or claim combined-platform availability while it is pending. Any unapproved or untested feature stays disabled and labelled. No third-party security sensor fallback.

## 5. Detection and investigation

### 5.1 Rule language

**REQ-DET-001** — Versioned, declarative YAML rule source with typed predicate AST. YAML is the authoritative Git-tracked authoring format; strict safe parsing rejects duplicate keys, aliases, anchors, custom tags, ambiguous scalar types and oversized documents. Compile to schema-validated canonical JSON AST for signed distribution and Swift evaluation; never execute YAML or arbitrary code. Rules declare platform(s), required capabilities, scope (endpoint or fleet), version, severity, confidence, evidence and optional ATT&CK mapping. Agents execute endpoint rules only; the backend validates/publishes bundles and executes only fleet rules.

**REQ-DET-002** — The sole YAML compiler is Python, in `rules/compiler/`, executed in CI/release tooling (not on the device or request hot path). Swift and Python consume the identical canonical JSON AST; Swift does not parse YAML in production. Define a normative operator semantics document: type-strict equality (no implicit numeric/string/bool coercion), null/missing and unsupported fields propagate unknown (NOT unknown stays unknown; AND/OR use three-valued logic; final match requires true), NFC string normalization with case-sensitive matching unless explicitly specified, integer ranges, UTC event-time boundaries, deterministic tie ordering by event ID, ancestry bounds, distinct counts, dedup and late event handling.

**REQ-DET-003** — Shared golden vectors run in both Swift and Python for shared primitives, sequences and windows on identical synthetic inputs; compare match/no-match/unknown, evidence IDs, counts and ordering, including missing fields, out-of-order inputs and edge timestamps. CI blocks divergence; fleet-only and endpoint-only capability fields additionally have platform-specific tests. No arbitrary code, shell, dynamic imports, network fetches or eval. P0 supports equality, membership, prefix/suffix, bounded substring matching, AND/OR/NOT, ancestor predicates, count thresholds, sequences and bounded time windows. Regex only after complexity/time safety review; avoid unbounded regex.

**REQ-DET-004** — Validate schema, rule length, predicate count, time window and known fields; cap correlation keys and state. Unknown sensor fields cause no-match plus coverage indication, not an implicit match. No claims of full Sigma compatibility; import a tested subset later.

Example YAML authoring source (illustrative, synthetic fixture only; compiler normalises platform and scope into signed manifest/AST):

```yaml
schema_version: 1
id: EXEC-003
version: 1
platform: macos
scope: endpoint
title: Executable matches a curated malicious code identity
severity: high
required_capabilities: [process.exec]
match:
  any:
    - field: process.sha256
      op: in
      value: ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
    - field: process.cdhash
      op: in
      value: ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]
dedup_window_seconds: 300
confidence: high
action: alert
```

Corresponding illustrative compiled JSON AST:

```json
{
  "schema_version": 1,
  "id": "EXEC-003",
  "version": 1,
  "platform": "macos",
  "scope": "endpoint",
  "title": "Executable matches a curated malicious code identity",
  "severity": "high",
  "required_capabilities": ["process.exec"],
  "match": {"any": [
    {"field": "process.sha256", "op": "in", "value": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]},
    {"field": "process.cdhash", "op": "in", "value": ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]}
  ]},
  "dedup_window_seconds": 300,
  "confidence": "high",
  "action": "alert"
}
```

**REQ-DET-005** — Repeated-character digests are test fixtures, not real indicators and must never ship in an enabled pack. Production EXEC-003 references reviewed signed typed IOC sets; compiler validates algorithm, digest length and scope (SHA-256 file vs native CDHash). Missing SHA-256 must not suppress an available CDHash match and vice versa; if neither can be evaluated, return unknown and expose the coverage reason; an intentional verified platform-binary SHA-256 skip is a documented scope exclusion rather than an unexpected hash failure. Preserve matching IOC provenance and confidence. When package-tool ancestry is independently established, attach `developer/supply-chain` and tool-family context to the existing EXEC-003 alert, not a second rule or alert.

**REQ-DET-006** — Use the immutable original exec event ID to join late evidence, not as the alert fingerprint. Apply the repeat-execution deduplication contract in §5.3; multiple digests, late enrichment and replay of one execution never increment occurrences twice. Ordinary npm postinstall shells, pip/brew workflows and unknown/unavailable hashes are negative or unknown fixtures, not malicious matches. Interpreted script content is not covered by native interpreter hash matches. Rule packs have manifest, version, content hash, signature, provenance and changelog. Ship default rules in alert-only mode.

**REQ-DET-007** — Support scoped suppressions by signing identity/path/rule with expiry, reason and audit entry; never suppress missing coverage indicators.

### 5.2 Initial detection catalogue

| ID | Detection intent | Dependencies / confidence notes |
|---|---|---|
| EXEC-001 | Unsigned/untrusted executable from user-writable temporary location | Exec + signing metadata; legitimate development common |
| EXEC-002 | Unusual interpreter ancestry from a newly observed executable | Exec + reliable ancestry; heuristic |
| EXEC-003 | Known malicious executable SHA-256 or CDHash match | Native exec plus verified typed IOC; delayed SHA-256 joins original exec; add package-tool ancestry context if verified; repeat runs aggregated per IOC/time bucket; each distinct exec counted once |
| PERS-001 | Newly observed LaunchAgent/LaunchDaemon pointing to suspicious executable | Native BTM add; corroborate signing/path and use inventory only as supplementary baseline |
| PERS-002 | Unexpected persistence change correlated with suspicious execution | Native BTM add/remove + ancestry; file/inventory supplementary, capability gated |
| SEC-001 | XProtect malware detection/remediation | Native XProtect event; separate detection from remediation result |
| SEC-002 | Gatekeeper user override | Native event required on macOS 26+; contextual, override is not malware proof |
| SEC-003 | Unexpected TCC permission change | Native TCC event required on macOS 26+; contextual |
| DEV-002 | Newly observed executable launched from dependency/cache directory | Exec/path; contextual not automatically malicious |
| DEV-003 | AI coding agent descendant executes newly observed unsigned binary | Verified attribution + exec/signing; heuristic |
| DEV-004 | Unusual local MCP server executable launch | Configured identities + exec; no prompt capture |
| FILE-001 | Burst of unusual file changes consistent with ransomware | Broad file coverage + baseline; P1, alert-only until validated |
| CRED-001 | Unexpected process attempts access to explicitly watched credential locations | Verified native ES open/access coverage and scope; report action and no content; P1 |
| MOB-001 | User-submitted URL matches signed malicious-domain indicators | iOS/macOS; canonical hostname, explicit check; not browsing history |
| MOB-002 | Outdated iOS release per signed advisory mapping | iOS OS version + mapping; distinguish risk from compromise |
| MOB-003 | Multiple independent jailbreak heuristic signals | iOS; confidence limited; no invasive probes |
| NET-001 | Observed connection/domain matches signed IOC | Both platforms only with provider telemetry and permission; verdict-only providers cannot emit this alert |
| HEALTH-001 | Sensor stopped, required entitlement/approval/FDA missing, revoked or unverifiable, coverage degraded or queue overflow | Health metrics, operational not malware alert; critical for FDA failure, deduplicated per episode |

**REQ-DET-008** — Use benign synthetic fixtures and authorised defensive simulations. Map ATT&CK techniques only where actual observed behaviours justify mapping; not all heuristics merit a technique ID. Each shipped rule needs documentation, required capabilities, expected false positives, positive/negative replay fixtures and severity rationale.

### 5.2.1 Detection placement and rule lifecycle (mandatory)

**REQ-DET-009** — Agent is authoritative for endpoint detections: local event normalisation, process graph on macOS, local posture/network checks where supported, IOC matching, bounded behavioural sequences, deduplication and local alert evidence. Future validated prevention executes locally; neither the Python backend nor AI sits in a synchronous endpoint enforcement path. Local rules run when unenrolled, disconnected or quota-limited. Backend owns signed rule/IOC distribution, fleet incidents, analyst workflows and secondary correlation of already generated alerts; it must not replicate full raw endpoint telemetry or claim to detect unobserved events. Device policy capabilities gate each rule and show unsupported/degraded status.

**REQ-DET-010** — Rule repository uses `rules/macos/`, `rules/ios/`, `rules/shared/`, `rules/fleet/`, `rules/schema/`, `rules/fixtures/`. Each change requires positive, negative and missing-capability cases, expected false-positive rationale and review. CI compiles deterministic canonical AST, checks platform field compatibility and signs only via approved release process. Update activation is atomic; malformed or tampered bundles leave last known good in place. Rollback is newly signed prior known-good content under the bounded epoch/version protocol in section 8. No recompilation required for supported rule operators. Threat intel packs have provenance, licence, expiry, confidence, size limits and explicit revocation. Offline expiry raises a stale warning; local alert rules continue with appropriate confidence. No arbitrary network fetch or remote code.

### 5.3 Alert semantics

**REQ-DET-011** — Alert fields: UUID, rule ID/version, severity (informational/low/medium/high/critical), confidence, status, first/last seen, occurrence count, device ID, short summary, evidence references, coverage, recommended next steps, optional MITRE mappings. General fingerprint: rule + device + relevant target identity + deterministic UTC event-time bucket. Severity and confidence are distinct.

**DET-EXEC-001 — Evidence join.** Use `(device_id, original_exec_event_id)` to join CDHash, delayed SHA-256 and package ancestry to a single observed execution. Persist unique `(rule_id, device_id, original_exec_event_id)` occurrence membership with the associated alert ID. Duplicate messages, repeated evaluation and enrichment update evidence idempotently; never increment the count twice for an execution. Bound pending joins and retain membership for the supported replay/enrichment horizon; expired late evidence is a coverage gap, not a new alert.

**DET-EXEC-002 — Repeat-execution aggregation.** EXEC-003 fingerprints are `(rule_id, device_id, typed_matched_IOC, floor(original_exec_occurred_at / dedup_window_seconds))`. Canonicalise IOC algorithm and digest, and use the configured window (300 seconds in the illustrative rule), original event time, not enrichment or upload time. Prefer a verified matching CDHash if already known; otherwise use the matched SHA-256.

**DET-EXEC-002a** — Once an execution is associated with an alert, its primary fingerprint remains stable. Persist occurrence, alias, aggregate revision and outbox state atomically or using the replay-safe transaction protocol in §4.5. Record other verified matching IOC identities as aliases for the same bucket. Look up aliases for subsequent executions to reuse the existing alert; never infer equivalence from a path or process name. If both aliases already identify separate alerts, keep existing IDs stable, record the relationship and attach the execution to exactly one deterministically selected alert (earliest created, then UUID); do not add counts to both or retroactively merge unrelated evidence. Publish the residual split risk when different digests are initially observable on different executions. Increment occurrence count only for a new distinct execution; retain earliest/latest event times and bounded evidence. Do not use a rolling window whose boundaries change on replay. A 300-second fixed window allows 288 buckets/day for one recurring IOC; the production default below reduces that load.

**DET-EXEC-003 — Recurrence and cloud load.** Treat 20 alerts/device/day as a nominal planning assumption, not a detection cap. Use a production EXEC-003 default 3,600-second window (24 buckets/day for one continuously recurring IOC, subject to separate IOCs and boundaries); retain the 300-second example as a fixture. Coalesce pending revisions of the same alert before upload; do not modify an already transmitted immutable message. Send cumulative occurrence count and monotonically increasing source revision, never a count delta. The cloud upserts the stable alert ID idempotently and never overwrites analyst disposition. Bound update frequency per alert (initially once per 15 minutes after first notification, with final pending revision and visible lag); the initial alert remains prompt. A burst of different IOCs or recurrence can exceed nominal budgets: apply existing admission/backpressure, retain local evidence and disclose delayed or omitted cloud delivery, never silently suppress local detections to fit the budget.

**REQ-DET-012** — Status transitions: open → acknowledged → resolved or false_positive; reopen with reason. A cloud analyst disposition does not erase local evidence. P0 cloud status is independent of local alert state and clearly labelled.

### 5.4 Investigation UX (P0)

**REQ-DET-013** — SwiftUI overview: sensor status and coverage, recent alerts, storage/queue, sync status. Alert details: rule explanation, severity/confidence, observed vs inferred facts, event chronology, evidence and process ancestry with missing nodes explicit. Hunting: typed time/path/hash/signing ID/rule filters and cursor pagination, no arbitrary SQL. Exports JSON/CSV with default redaction; escape spreadsheet formula prefixes. Rules screen: enable/disable, version, coverage, test results and local suppressions. Settings: retention, opt-in cloud, diagnostics, disconnect and delete local data. UI accessible via VoiceOver, keyboard and dark mode.

### 5.5 Response safety

**REQ-DET-014** — P0 response is investigation, acknowledgement and recommended manual action only. P1 may support first-party local user-confirmed process containment after identity validation, authorisation and conflict testing; P2 native execution prevention requires the section 4.3 gate. Display exact scope, rationale, expected impact and rollback. Do not change existing managed policies without owner approval. No automated quarantine, process killing or isolation in P0. No remote executable payloads ever. Any later destructive action requires separate threat model, human confirmation, auditability, validation of process identity and safe recovery path. Never promise ransomware prevention based on after-the-fact logs.

## 6. Cloud control plane

### 6.1 Worker design

**REQ-CLD-001** — Python Worker receives API traffic under `/api/v1/`; serves React static assets via configured Worker asset binding. Use FastAPI ASGI integration if deployed CPU benchmark meets limits. Otherwise replace routing with a lightweight native Python Worker handler while preserving every Pyloquent repository and contract. Static assets should bypass Worker CPU when appropriate; protected data always requires authenticated API access. No sensitive data in static builds, URLs, browser localStorage or shared caches. No R2/KV/Queues required for MVP.

**REQ-CLD-002** — **Exclusive Pyloquent rule (non-negotiable):** All cloud DB reads, writes, aggregates, transactions, batch operations, schema changes, seeds, tests and cleanup use Pyloquent models, query builder, schema builder, migration system or its supported D1 adapter APIs. No app-level raw SQL (including raw expression escape hatches), direct D1 binding queries, D1 REST calls, sqlite3, alternative ORM, or manually authored SQL migrations. Only Pyloquent internals may call D1 primitives or generate SQL. Binding is passed to the Pyloquent adapter only. Provisioning an empty database and assigning a binding through Wrangler is infrastructure setup, not an exception for querying data.

**REQ-CLD-003** — Verify a Pyloquent-managed migration execution path on actual D1, including migration tracking; if unsupported, extend/fix Pyloquent upstream or pin a reviewed fork. No workaround bypass. Same policy applies to ingestion, backfills, retention, health, analytics and integration tests. GRDB is exclusively the independent local database layer for Swift macOS and iOS apps. Pyloquent is mandatory for all cloud D1 data and schema access; the Swift-only endpoint has no Python runtime. This scope is settled.

### 6.2 Dependencies and implementation gate

- **REQ-CLD-004** — Maintain a project-controlled Pyloquent fork from M0, preserving upstream licence and attribution; pin an immutable reviewed commit and integrity-checked build artifact with native D1 binding support. Assign an owner, maintenance capacity, upstream tracking/security patch review and regression CI; upstream fixes where practical. No assumption that the current alpha/small-maintainer dependency is production-ready. Lock dependencies using official Python Worker tooling; validate before use.
- **REQ-CLD-005** — Validate imports, binding initialisation, CRUD, filters, cursor pagination, uniqueness handling, upserts, transaction/batch semantics and schema/migration support in local Workers runtime and deployed staging D1. D1 batches differ from traditional interactive SQL transactions; use only supported Pyloquent atomic batching. Do not rely on `BEGIN/COMMIT` in Workers or pretend sequential independent writes are atomic.
- **REQ-CLD-006** — Use request-scoped database context or verified safe immutable/shared manager configuration; never mutate global tenant/request state across overlapping requests. One private deployment boundary; every device and membership access still scope checked.
- **REQ-CLD-007** — Define repository interfaces; route handlers must not import D1, models must not use a global mutable request identity. Instrument query counts and timings without logging sensitive values.
- **REQ-CLD-008** — CI AST/import lint rejects direct binding query calls, alternate DB packages, raw query methods and non-Pyloquent migration paths outside the approved third-party adapter. Code review checks indirect bypasses. If any gate fails, block release; do not silently relax this requirement.

### 6.3 Cloud schema (logical; implement via Pyloquent migrations)

**REQ-CLD-009** — All timestamps UTC; IDs UUID; explicit foreign keys; indices and uniqueness constraints. Keep JSON evidence bounded, validated and redacted. Retention jobs use indexed cursor batches.

| Table | Key columns and constraints |
|---|---|
| memberships | id PK, oidc_subject unique, role, enabled, created_at |
| devices | id PK, label, platform, os_version, agent_version, status, last_seen_at, coverage_json, policy_version; index last_seen_at |
| enrolment_tokens | id PK, token_hash unique, expires_at, consumed_at, creator_id |
| device_credentials | id PK, device_id FK, token_hash unique, expires_at, revoked_at; index device_id |
| alerts | id PK, device_id FK, immutable platform, rule_id, rule_version, immutable reported_severity (analyst severity override separate if added), confidence, first_seen_at, last_seen_at, count, status, summary, evidence_json, source_revision, cloud_created_at (server UTC immutable); indexes cloud_created_at/platform/reported_severity, status/cloud_created_at, device/time and status/reported_severity/time (severity filter maps to reported_severity) |
| incidents | id PK, fingerprint unique, correlation_rule_id/version, first_seen_at, last_seen_at, severity, status, summary |
| incident_alerts | incident_id FK, alert_id FK, composite unique; cascade or explicit bounded retention handling |
| alert_notes | id PK, alert_id FK, author_id FK, text, created_at |
| policies | id PK, scope, epoch, version, composite unique scope/epoch/version, manifest_json (including predecessor digest), signature, digest, created_at, state; immutable signed history retained for supported channel lifetime |
| policy_epoch_transitions | scope + epoch unique, immutable signed root transition and initial manifest digest; permanent history for supported channel lifetime |
| overview_daily | Closed UTC cloud_created_at day + platform + reported_severity composite unique, alert_count; immutable dimensions, atomically replaced daily totals; no status projection |
| overview_day_state | UTC day PK, generation, completed_at, dirty flag; bounded scheduled reconciliation/checkpoint |
| audit_log | id PK, actor_type/id, action, target_id, outcome, request_id, created_at; index created_at |
| ingest_receipts | device_id + message_id composite unique, payload_digest, received_at; index received_at |

**REQ-CLD-010** — Do not store full endpoint telemetry, raw command lines, secrets or original files. No fleet-wide process database. Maximum evidence per cloud alert 8 KiB, summary 512 characters, device label 128 characters, note 2 KiB. Use stable source revisions so retries cannot overwrite newer evidence or analyst disposition. Reject IDs belonging to other devices. Use composite indexes aligned to real query plans, bounded queries, no N+1 loading. Audit events for security-sensitive state changes, not every read.

### 6.4 Authentication and enrolment

**REQ-CLD-011** — Admin/viewer web access through Cloudflare Access or standards-compliant OIDC. Validate signed JWT issuer, audience, expiry and signature against trusted JWKS; never trust spoofable identity headers. Cache public keys safely; fail closed when verification impossible. Bootstrap first admin via explicit deployment configuration; no open public signup. Roles: admin manages devices/policies/users, analyst manages dispositions/notes, viewer reads; each request checks role. Use same-origin API, strict CORS, CSRF protection for cookie-based sessions, CSP, no unsafe HTML rendering. Configure Access to protect dashboard and human API routes while leaving only specific device endpoints reachable with separate device authentication; disable bypass origins/routes or enforce authentication in Worker too. Do not ship default credentials.

**REQ-CLD-012** — Enrolment: admin creates a high-entropy, single-use token, expires after 10 minutes, stored hashed. Agent sends token over HTTPS, atomically consumes it and creates device credential. Issue a cryptographically random 256-bit opaque bearer token; store only its hash in D1 and plaintext in the macOS private service credential file or iOS Keychain (sections 4.6–4.7). Use constant-time comparison where applicable. Tokens scoped to one device, rotate every 90 days or on compromise; revoke immediately; never echo tokens in logs. Retry ambiguous enrolment safely via explicit admin reissue; no duplicate registration from replay. Device heartbeat, ingestion and policy fetch require active credential.

**REQ-CLD-013** — Enforce per-device payload and admission limits; reject excessive or unauthenticated traffic before expensive work where possible. Cloud edge rate-limit features are plan-dependent; do not claim guaranteed protection from quota exhaustion on Free.

### 6.5 API contract v1

**REQ-CLD-014** — JSON only, HTTPS, content-type and schema validation; consistent error `{error:{code,message,request_id}}`. UTC timestamps, UUIDs; limit default 50/max 100, stable opaque cursor derived from ordered time+ID. Device endpoints derive device identity from credential, not request body. Human endpoints enforce RBAC. No arbitrary SQL or arbitrary field sorting. Reject request >128 KiB (application cap), batch above negotiated profile cap (absolute maximum 25 messages), unknown required schema version; apply lower caps when benchmarks demand. Return 400 invalid, 401 unauthenticated, 403 forbidden, 404 not found, 409 conflict, 413 oversized, 422 schema error, 429 throttled, 503 unavailable. Retryable responses carry Retry-After when feasible. Security mutation responses `Cache-Control: no-store`.

| Method / path (prefix `/api/v1`) | Actor | Contract |
|---|---|---|
| POST /enrolment-tokens | Admin | Create token once; expiry; audit |
| POST /devices/enrol | Enrolment token | Consume token; return device ID and credential |
| POST /device/heartbeat | Device | Version, coverage, queue/storage counters, protection status, reason codes, permission verification state/time (macOS FDA), sensor session and connectivity; capability-dependent fields on iOS |
| POST /device/alerts/batch | Device | message IDs, source revision, redacted alert snapshots; per-item receipt |
| GET /device/policy | Device | Signed manifest/bundle; ETag; 304 if unchanged |
| POST /device/credential/rotate | Device | Rotate with bounded overlap and audit |
| GET /devices | Human | Paginated device list, status filter |
| GET /devices/{id} | Human | Device detail and coverage |
| POST /devices/{id}/revoke | Admin | Revoke credentials, audit |
| GET /alerts | Human | Paginated indexed severity/status/device/time filters |
| GET /alerts/{id} | Human | Redacted evidence and notes |
| PATCH /alerts/{id} | Analyst/admin | Disposition, reason, expected version; conflict on stale update |
| POST /alerts/{id}/notes | Analyst/admin | Add bounded note |
| GET /overview | Human | Bounded recent summaries; no unindexed full-history scan |
| GET /policies | Human | Policy version and state |
| POST /policies | Admin | Register externally signed verified bundle; audit |
| GET /audit | Admin | Paginated security audit log |
| GET /me | Human | Role and deployment identity |
| GET /health | Public minimal | Only liveness; no database details or secrets |

**REQ-CLD-015** — Cloudflare’s current D1 limits documentation explicitly describes native `db.batch()` as one query against the invocation limit; analytics still counts individual statements and row reads/writes. Treat this as documented provider behaviour, not a verified Pyloquent/runtime result. M0 must prove actual binding calls, atomicity and observed quota accounting, including a batch containing more than 50 individually valid statements in isolated Free staging through the pinned ORM. Until verified, budget conservatively as if each statement counts separately.

**REQ-CLD-016** — Maximum 100 bound parameters per individual query; M0 must inspect the ORM-generated statement and parameter counts, especially `executemany`: require per-row prepared statements inside native batch or parameter-safe chunks (e.g. 15 bound values × 6 rows = 90; a 25 × 15 multi-row statement is invalid). Include auth, lookup, audit and maintenance overhead. Free limit 50, target ≤40 counted operations including worst-case duplicate/conflict paths; Paid limit 1,000, retain portable target where feasible. Start with max 8 items on Free until measured, negotiate up to 25 only after verified; Paid cap 25 initially.

**REQ-CLD-017** — If the ORM fails, fix the pinned fork, reduce safe batch size or implement a tested recoverable protocol through Pyloquent only. Never split atomic receipt/alert writes into independently acknowledged calls. No raw SQL or direct binding bypass.

**REQ-CLD-018** — Batch ingestion must be idempotent. Each item has immutable message_id and payload_digest; duplicate same digest acknowledged, different digest rejected and audited. Use atomic Pyloquent-supported batches/constraints for receipt + corresponding alert writes, or explicitly design and test an equivalent recoverable idempotency state machine; acknowledge only durable accepted items. Partial success must have unambiguous item results. No 200 for failed persistence. Verify source revision monotonicity and preserve human disposition fields. If ORM cannot express safe atomic semantics, block implementation until fixed.

### 6.6 Synchronisation

**REQ-CLD-019** — Both agents maintain a persisted outbox. macOS sends heartbeat every 15 minutes with bounded jitter (maximum two minutes) and batches alerts within 60 seconds when online; iOS syncs opportunistically as permitted by the OS (section 4.7). Retry network/429/5xx with exponential backoff + jitter (max 1 hour), respect Retry-After, pause on revoked credentials. Keep message ID and canonical payload immutable across retry. Coalesce unsent alert revisions and bound subsequent occurrence-only updates as required by DET-EXEC-003; once sent, retry the immutable version and enqueue a newer cumulative revision separately. Mark delivered only after explicit durable receipt.

**REQ-CLD-020** — Do not retry permanent schema errors forever; isolate failed item and show local error. Local detections continue offline. macOS fetches signed policy every 60 minutes or on manual refresh; iOS fetches on foreground and permitted background opportunities. No command polling. Distinguish last successful sync vs last sensor observation in UI. Browser refresh defaults 60 seconds only while visible; no realtime WebSocket required.

### 6.6.1 Fleet correlation (P0)

**REQ-CLD-021** — Python evaluates separate fleet-scoped declarative rules against selected redacted alerts only. P0 examples: same high-confidence IOC observed on two distinct enrolled devices within 24 hours; same approved risk signal on multiple devices; related alerts grouped by a deterministic rule fingerprint. Incident records preserve source alert IDs, rule versions, time range, platform, confidence and explanation; never infer cross-device infection from co-occurrence alone. Use indexed queries and bounded candidate windows, cursor-based processing, idempotent upserts, unique incident/alert membership and a durable progress cursor through Pyloquent.

**REQ-CLD-022** — Run asynchronously from ingestion via bounded scheduled processing, not a synchronous prerequisite for alert receipt; retry/lag visible and cap work to measured deployment-profile CPU and billing budget. Expire incident evidence with its constituent alerts and preserve only policy-permitted summaries. Advanced statistical anomaly detection is P1, subject to data sufficiency, privacy and budget. No raw fleet telemetry, no database bypass and no remote enforcement based on incident correlation.

**REQ-CLD-023** — Add authenticated human endpoints GET `/api/v1/incidents`, GET `/api/v1/incidents/{id}`, PATCH `/api/v1/incidents/{id}/status`; use existing pagination, RBAC, audit and validation rules. Device heartbeat/alert schemas add platform, capability flags, posture summary and last observation time; accept OS-scheduled iOS delivery without treating delayed heartbeat as proof of compromise.

### 6.7 Web dashboard

**REQ-CLD-024** — Unified macOS/iOS overview with explicit platform filters, capability and posture views, incident grouping and alert links; separate last check, last sync and protection status. On macOS display mandatory FDA verification state, last verified time, actionable failure reason and detection-only scope. A stale/missing heartbeat or expired permission verification MUST render status unknown/stale instead of protected; an offline Mac may still be protected locally, but the dashboard cannot assert that without fresh evidence. Use two configured 15-minute heartbeat intervals plus at most two minutes jitter as the remote liveness limit (32 minutes by default).

**REQ-CLD-025** — Display “Last reported protected” with receipt age, not an unqualified current-protection assertion; show that a stopped agent may remain last-reported healthy for up to 32 minutes. Separately expire current FDA evidence at its reported remaining validity, capped at 300 seconds from server receipt; after expiry the current protection state is unknown even if device liveness is not yet stale. Historical status may remain visible only as explicitly labelled history. Do not renew FDA freshness from an old heartbeat, replayed evidence or server receipt alone. Display last reported verification and receipt time with clock-skew limitations. A stale heartbeat cannot be presented as current protection.

**REQ-CLD-026** — Use the server receipt timestamp for liveness and treat device timestamps as untrusted. Do not apply the macOS FDA requirement to iOS. Overview: recent alert counts by severity, coverage, active/stale devices, quota/retention status (label estimates). Devices: searchable paginated list, health history limited to latest counters, permissions, last seen, agent/rule versions, revoke. Alerts: filters, bounded evidence and process excerpt, disposition and notes; clearly state full evidence remains local. Policies: signed version/history and staged activation; no arbitrary code. Audit: actor, action, timestamp and result. Settings: deployment identity, retention, enrolment and role access.

**REQ-CLD-027** — Responsive design; accessible charts with text alternatives. No external analytics or CDN assets required. Browser only uses typed API client.

## 7. Deployment profiles, capacity and cost

**REQ-CAP-001** — Cloudflare **Workers Paid**, not the separate Cloudflare Pro website plan, is the recommended operational subscription. Free remains supported for development/evaluation/personal fleets only after its own performance gate. No automatic subscription upgrade; operator explicitly selects profile. Limits below are planning inputs as of 2026-11-27; recheck before provisioning.

| Resource | Workers Free | Workers Paid |
|---|---:|---:|
| Base subscription | $0 | $5/month (USD, before taxes) |
| Worker requests | 100,000/day | 10M/month included; $0.30/M extra |
| Worker CPU | 10 ms/request | 30M CPU-ms/month included; $0.02/M extra; configure per invocation limit |
| D1 reads | 5M rows/day | 25B/month included; $0.001/M extra |
| D1 writes | 100,000 rows/day | 50M/month included; $1/M extra |
| D1 calls per invocation | 50 | 1,000 |
| D1 per database storage | 500 MB | 10 GB |
| D1 account storage included | 5 GB | 5 GB-month; $0.75/GB-month extra |

**REQ-CAP-002** — Static asset requests served directly are free. Limits and included usage may be shared with other account workloads; reads count rows scanned and writes include index overhead. Since 2026-09-01, Free D1 queries fail on excess daily rows read/written. Paid can incur overages; no claim of a hard $5 bill. Enable provider billing/usage alerts where supported, per-device admission controls, configurable caps, bounded scheduled processing and explicit operational runbooks. Configure Paid API CPU limit conservatively (initial 100 ms where supported; benchmark separately for scheduled tasks) and never use more CPU merely because it is available. Local protection continues on cloud throttling or exhaustion. No additional paid infrastructure (including PIR or DNS resolver) is required by P0.

### 7.1 Workload and dashboard read budget

**REQ-CAP-003** — Planning nominal scenario for both profiles: 10 devices, 20 alerts/device/day, 2 analysts, 15-minute heartbeat, hourly policy poll. 960 heartbeats + up to 200 alert upload requests + 240 policy polls + 960 dashboard refreshes (2 analysts × 8 h × 60) = 2,360 API requests/day before other operations; add 25% retry/maintenance headroom for 2,950/day. Mobile sync is opportunity-based; heartbeat count is budget equivalent only. At 8 KiB evidence/alert, 6,000 alerts over 30 days occupy ~47 MiB payload before metadata/indexes. A 6,000-row scan on each refresh would alone consume 5.76M reads/day; explicitly forbidden. Nominal request count assumes new alerts only; recurrence revisions add traffic.

**REQ-CAP-004** — A continuously recurring single IOC can produce 24 distinct hourly alerts and roughly four revision opportunities per hour per device (including the initial upload at the start of a bucket when aligned, plus possible final flush/retry). M0 measures a separate recurrence/storm scenario and includes actual revision, receipt, audit and index overhead in the Free/Paid budgets; the nominal 20 is not a hard safety cap.

**REQ-CAP-005** — `/overview` uses a deliberately simple hybrid design. Historical chart means unique alerts by immutable **cloud receipt creation UTC day**, platform and originally reported severity, not occurrence date, rolling 720-hour totals or current disposition. Preserve first/last observed timestamps separately. Use 30 UTC calendar days (today plus 29 closed days); retention is aligned to calendar days for overview counts. New/late uploads belong to the server UTC day of durable initial insertion; assign creation time within the atomic persistence operation where supported by Pyloquent. If a transaction crossing midnight inserts into an already closed day, atomically mark that day dirty, using the same reconciliation protocol as deletion. Retries and severity/disposition changes do not move existing alerts between buckets.

- **REQ-CAP-006** — Materialise only closed UTC days by platform and reported severity: at most 29 × 2 × 5 = 290 summary rows for normal history. One bounded scheduled job after midnight computes each newly closed day using the creation-time index and atomically replaces its full small set of totals and marks the day complete. No per-alert projection, status deltas, or device-state projection. Re-running is idempotent. Retention removes expired day summaries with raw day deletion; if deleting a subset of a retained closed day (privacy deletion or correction), mark it dirty atomically with the deletion and recompute via bounded job. Use generation/compare-and-set or equivalent Pyloquent atomic guard so concurrent deletion cannot publish stale totals as fresh. Until complete, label missing/dirty days as pending; do not perform history scans in refresh requests.
- **REQ-CAP-007** — Count today's unique alerts live through indexed creation-day queries, nominal ~200 alerts/day. Count unresolved alerts live via status index (`open` and `acknowledged`), with hard bounded candidate read cap initially 300, returning exact counts below the cap and a labelled “300+” lower bound when exceeded; never scan an unbounded open backlog. Use a single bounded indexed scan and aggregate in Python or ORM-supported bounded query; no N+1. Count current device health from bounded current inventory (nominal ten devices), with explicit cap and lower-bound label for larger fleets. Do not present partial counts as exact. Today's count also has a bounded cap and overflow label, chosen at M0. Auth, query plans, index amplification and all reads count towards budget.
- **REQ-CAP-008** — Nominal estimate per refresh: 290 closed-day summary rows + 200 current-day alert rows + open alerts (up to ~300 at initial cap) + device and auth overhead. At 960 polls, 500–850 reads/refresh implies ~0.48–0.82M rows/day before other operations, estimates not measured provider reads. Target nominal ≤850 rows/refresh and hard target ≤1,000 measured, inclusive of auth; total Free nominal daily reads ≤1.25M per section 7.2. Reduce refresh frequency, caps or fleet size if necessary; Paid does not waive efficiency. Hidden tabs stop polling, backoff on error, lists/details on demand. Test 960 polls/day plus retries, backlog, midnight, late ingestion, concurrent privacy deletion, partial day expiry and job crash using actual D1 metadata through Pyloquent. Publish last successful historical refresh and completeness.

### 7.2 Retention and measured budgets

**REQ-CAP-009** — Free nominal budget: ≤25% of daily request/read/write quotas inclusive of all Hachiman operations, ≤300 MB DB, actual headroom against other account workloads. Paid: start with same ten-device reference workload; measure capacity before publishing larger fleet claims. Target nominal monthly usage ≤25% of included request/CPU/read/write amounts and <5 GB-month account D1 storage unless explicitly approved; configure app retention/admission limits per deployment. Monitor actual usage and index amplification via provider analytics and Pyloquent adapter metadata; no direct app DB queries.

**REQ-CAP-010** — Warn at 70% of configured budget, reduce nonessential refresh/correlation and reject new cloud evidence before 85% where observable. Counters are estimates unless reconciled with provider data; no guarantee against hostile quota exhaustion or surprise overages. Cloud retention: alerts/notes 30 UTC calendar days by parent alert receipt day, receipts 7 days (longer than retry horizon), audit 90 days, latest device state; expire/revoke credentials safely. Cursor-based bounded scheduled cleanup via Pyloquent, with resumable progress and closed-day summary invalidation/removal.

**REQ-CAP-011** — Keep the latest 30 UTC calendar days including today by server cloud_created_at; do not silently mix rolling expiry with calendar-day chart semantics. Admin export is paginated and redacted. On limits return retryable failure when possible, preserve local outbox and back off.

### 7.3 Performance and release gates

**REQ-CAP-012** — Deploy staging on both profiles and measure cold/warm requests, auth, ORM, serialisation, native batches, bound parameters, dashboard closed-day summaries and bounded live counts, correlation, cleanup, CPU and D1 metadata. Free targets P95 CPU ≤7 ms, P99 ≤9 ms; Paid provisional targets P95 ≤30 ms, P99 ≤75 ms and stay within configured per-invocation limits and monthly CPU budget; validate/adjust via recorded M0 evidence. Both profiles require 24-hour nominal soak and fault/overload tests, no quota failures at nominal load, no ORM bypass. If Free fails, optimise or reduce supported capacity and label Free unsupported for operational use until verified; Paid is the operational release gate, not a workaround for unsafe persistence. Cost modelling uses measured aggregate CPU, requests, read/write rows, storage, retry amplification and other account usage, not just invocation limits.

## 8. Policies, updates and optional AI

### 8.1 Signed update and recovery protocol

**UPD-001 — Trust separation.** Canonical JSON manifests carry channel, scope/deployment ID, key epoch, bounded integer sequence, predecessor manifest digest, issued/expiry timestamps, min agent version, content digest and Ed25519 signature. Separate release, public-content and deployment-policy signing keys. Embed a project offline recovery-root public key in both signed apps; public release/content signing keys are authorised by root-signed key metadata. Enrolled installations additionally pin their own deployment recovery root via verified out-of-band fingerprint. A deployment cannot replace the project root or public update channel. Keep recovery private keys offline; backup and recovery ceremonies are documented. Routine content releases never require access to either offline root.

**UPD-002 — Monotonic activation.** Maintain durable high-water marks per channel/scope as `(epoch, sequence, digest)`. Initial sequence 1; normal manifests advance exactly one with authenticated predecessor links. Same sequence/same digest is idempotent; conflicting digest, unsigned key changes, arbitrary jumps and old epochs are rejected. Sequence capped at 2^31−1; rotate before exhaustion. Validate signature, scope, schema, compatibility, time bounds and size before activation; persist active bundle and high-water mark atomically. Do not reset trust by deleting local state.

**UPD-003 — Permanent history and catch-up.** Keep complete immutable signed manifest history and epoch-transition records for each public and enrolled deployment channel for its supported lifetime, not merely a bounded rolling history. Historical payloads need not be retained if not required for verification; preserve manifests, predecessor digests and key authorisations. Public history uses static release artefacts; enrolled history uses Pyloquent-managed policy records and operator backup/export. Routine retention must not purge these records; monitor storage and reserve capacity.

**UPD-003a** — Bound retrieval and verification per page/session, not total history length. Stage verified chain progress durably without activating obsolete intermediate content or advancing the active high-water mark; resume after interruption and activate only the final valid bundle. Historical manifests may be expired for activation but remain verifiable chain evidence under their authorised epoch, never installed as current content. Keep last known good on missing or invalid history and expose the failure. Test offline catch-up across many pages, process restart and publication gaps; no routine checkpoint renewal or offline-root signing.

**UPD-004 — Epoch transition and recovery.** Only a rare offline-root ceremony authorises a transition to exactly the next epoch, new operational public key, revocation of old key and sequence reset to 1. The signed transition includes an exact new-epoch initial manifest digest, channel, scope and previous epoch; it independently supersedes the old epoch and does not require consent of a compromised operational signer. Durable transition records serve as epoch-boundary checkpoints and do not expire solely because time has passed; normal content validity and signer revocation still apply.

**UPD-004a** — Verify each root-signed transition in order to cross multiple rotations, then verify the new epoch’s contiguous history. Never install an expired or revoked old-epoch payload. Reject forged or conflicting transitions and lower epochs; a client may skip abandoned old-epoch content after verifying the root transition. Root loss/compromise requires an independently trusted app upgrade or explicit authenticated administrator rebootstrap, not implicit trust reset. No routine fresh checkpoints, checkpoint signing key or scheduled offline-root ceremonies.

**UPD-005 — Rollback and compromise handling.** A valid operational signer can still publish harmful rules; use staged rollout, dry-run tests and an independent root revocation path. The operator may pause new activation without disabling last-known-good local detection. Rollback uses the next signed sequence containing prior known-good content, or an authorised epoch transition. Test huge signed sequence, skipped versions, conflicting digest, stale replay, wrong scope/root, forged transition, invalid or expired final bundle, interrupted activation and offline catch-up across multiple rotations. Neither expiry of intermediate manifests nor absence of a routine fresh checkpoint strands a device with intact history and a current valid final bundle.

### 8.2 Unenrolled public updates

**REQ-UPD-001** — All devices, including unenrolled Macs/iPhones, ship with an initial verified rule/IOC/advisory bundle and embedded project trust anchor. A project-controlled public HTTPS release channel (static signed artefacts, e.g. GitHub Releases; no account, device identifier, API token or telemetry upload required) publishes manifests, bundle digests, complete immutable manifest history, durable root-signed epoch transitions and recovery-root metadata. Clients fetch on macOS periodic jittered/manual checks and on iOS foreground/permitted background opportunities. Verify signatures independently of transport; expose update age and channel availability; retain last known good if offline/invalid.

**REQ-UPD-002** — No mandatory cloud enrolment or app binary release to receive rule updates. Allow manual signed bundle import for offline installations. No arbitrary remote code; signed data-only updates. Enrolled deployment policy may add local rules/suppressions, subject to capability and safety constraints; public IOC/rule provenance remains distinct. Publish key rotation and channel outage runbook. Default public fetch is disclosed and configurable; opt-out retains offline rules and shows stale status.

### 8.3 Optional local AI analysis (P2)

**REQ-UPD-003** — P2 AI analysis is optional and runs locally by default. Input only redacted selected alert context; do not feed full source code, prompts or credentials. Treat all telemetry as untrusted data, including prompt-injection text. Model output is advisory and labelled, never an enforcement decision. No tool calls, command execution or autonomous responses. Resource limits, cancellation, model licensing and evaluation required. Deterministic rule engine is authoritative and functional without AI.

## 9. Threat model and privacy

| Threat | Required mitigations |
|---|---|
| Malicious local process or malformed log | Bounded parsing, no shell, schema checks, privilege separation, fuzzing |
| Local unprivileged user accesses daemon | XPC identity + user authorisation, private DB/log permissions |
| Root compromise | Explicitly unsupported strong tamper resistance; expose evidence gaps, no claims of immunity |
| FDA-enabled sensor compromise or revoked permission | Restrict privileged code and exec-only hashing, authenticated bounded IPC, no arbitrary file reads, no silent grants; runtime health verification, critical operational alert and stale-state handling (SEC-FDA-001) |
| Compromised endpoint forges telemetry | Scoped credentials, schema validation, provenance, revocation; no trust in absence |
| Stolen device credential | Private daemon file on macOS, Keychain on iOS; hash server-side, scope, expiry, rotation, revoke |
| Cross-device access / IDOR | Server-side ownership and role checks on every operation |
| Cloud/admin compromise | Minimal uploaded evidence, signed policies, no remote shell, audit and revocation |
| Supply chain dependency compromise | Lockfiles, checksums, SBOM, dependency review, restricted CI, signed releases |
| Denial of service / quota exhaustion | Bounded work, rate controls, local-first detection, backoff and clear degradation |
| XSS/CSRF/token leakage | CSP, escaping, same origin, CSRF controls, no secret logs or query strings |
| Rule or policy abuse | Signed data-only DSL, resource bounds, safe defaults, explicit prevention opt-in |

**REQ-SEC-001** — Privacy: cloud enrolment opt-in, preview upload categories, path redaction, no prompt/source collection, documented deletion/export, configurable retention. No claim of end-to-end encryption: TLS protects transit, Cloudflare processes/stores selected evidence. Assess organisational privacy requirements before employee monitoring; do not assume data residency or regulatory compliance. Local diagnostic export excludes secrets and requires user approval. Do not collect raw command-line arguments by default.

## 10. Repository and delivery

```text
/
  SPEC.md
  README.md
  LICENSE
  SECURITY.md
  CONTRIBUTING.md
  docs/
    architecture/      # ADRs, diagrams, trust boundaries
    operations/        # installation, incident handling, upgrade, recovery
    detection/         # rule documentation and capability matrix
  contracts/
    event-v1.schema.json
    alert-v1.schema.json
    policy-v1.schema.json
    openapi-v1.yaml
  endpoint/
    Package.swift
    Sources/           # modules in section 4.1
    Tests/
    HachimanApp.xcodeproj/ # macOS app, daemon, first-party ES system extension
    HachimanMobile.xcodeproj/ # iOS app and approved extension targets
    Installer/
      profiles/        # hachiman-pppc.mobileconfig; hachiman-system-extension.mobileconfig templates
  rules/
    schema/
    compiler/         # sole Python YAML compiler and AST semantics
    macos/
    ios/
    shared/
    fleet/
    fixtures/
  cloud/
    pyproject.toml
    uv.lock
    wrangler.jsonc
    src/
      entry.py
      api/
      auth/
      models/
      repositories/    # all D1 access through Pyloquent
      services/
      correlation/    # bounded fleet-only rules, Pyloquent repositories
      schemas/
      migrations/      # Pyloquent-managed
    tests/
  web/
    package.json
    src/
    tests/
  scripts/             # build, sign, deploy; no database bypass
  .github/workflows/
```

**REQ-BLD-001** — Maintain architecture decision records (ADRs) for sensor choice, Swift-only endpoint, exclusive Pyloquent usage, local-first telemetry, cloud identity and signed policies. Contract changes require versioning and backward-compatibility tests. Keep development/staging/production environments and D1 databases separate. No credentials in checked-in configuration. Pin Swift/Python/npm dependencies and CI action revisions. Document required tools and exact supported versions after first integration spike.

### 10.1 Build and deploy workflow

1. **REQ-BLD-002** — Bootstrap Swift packages and Xcode 26+ build; set macOS and iOS deployment targets to 26.0 in all applicable packages, app and extension targets, and enforce Swift 6 language mode with strict concurrency. CI MUST reject deployment targets below 26.0. Run deterministic tests against fixtures without elevated privileges. Run separate authorised real-sensor tests on stock Mac hardware or supported VM.
2. **REQ-BLD-003** — Build SwiftUI containing app, daemon and first-party EndpointSecurity system extension. Sign all binaries and applicable packages with appropriate entitlements and hardened runtime. Verify installation/uninstallation, notarise and staple where applicable. Unsigned developer builds are not release artefacts.
3. **REQ-BLD-004** — Install locked Python and npm dependencies. Build web assets and run backend/contract/web tests. Configure `python_workers` compatibility flag and pinned compatibility date; verify official Python deployment tooling and static asset routing.
4. **REQ-BLD-005** — Provision empty staging D1 database via Wrangler; bind it to Python Worker. Apply schema through verified Pyloquent migration runner. Run migration smoke checks through Pyloquent; no direct SQL, including for rollback or seeding.
5. **REQ-BLD-006** — Configure staging secrets, Access/OIDC, deployment identity and policy signing public key. Deploy Worker/static assets and run end-to-end tests on both actual Free and Workers Paid staging profiles.
6. **REQ-BLD-007** — Obtain successful performance and security gates. Require explicit production environment approval. Provision production DB, apply approved forward-compatible Pyloquent migrations, deploy and verify authenticated health. Use staged releases; operator explicitly selects Free or Workers Paid; never auto-upgrade billing.
7. **REQ-BLD-008** — Verify agent enrolment, heartbeat, alert arrival, disposition, revocation and local offline behaviour. Publish signed releases, hashes, SBOM, release notes, known limitations and migration/recovery notes.

**REQ-BLD-009** — Infrastructure secrets and Apple signing credentials belong in controlled CI secrets/key management, never source code. Avoid long-lived broad Cloudflare API tokens; use scoped deployment credentials. Rollback Worker only to schema-compatible revision; database recovery requires a documented provider-level backup/restore plan with authorised operators, not a direct application DB access path. A backup/restore operation is infrastructure recovery, not a method for application queries or writes. Test backup/recovery and document D1 recovery features available on chosen plan. No production deployment is authorised by this specification alone.

## 11. Non-functional requirements and acceptance criteria

The following are engineering targets, not observed benchmarks. Test on at least one supported Apple Silicon Mac, with reference hardware/OS and workload published; repeat against each release-supported macOS version.

| ID | Requirement / measurable acceptance |
|---|---|
| NFR-01 | Normal load: daemon steady-state RSS ≤150 MiB excluding extension/UI; average daemon CPU ≤2% of one logical core over 30-minute idle/light workload. Measure extension RSS/CPU separately and publish total overhead; set extension budget at M0 based on real events. |
| NFR-02 | Replay sustained and burst workloads derived from M0 measured p95/p99 rates, peak burst duration and headroom (initial provisional floor: 100/s for 10 min and 1,000/s for 10 s, not a capacity claim); no crash or unbounded memory. Any loss explicitly counted and surfaced; no silent losses. |
| NFR-03 | P95 immediate-event local detection latency ≤2 s from receipt of native ES callback under nominal load; separately report IPC and detection processing latency. Asynchronous SHA-256-dependent detections have separate measured M0 latency/coverage targets (NFR-21). |
| NFR-04 | Crash/restart and IPC retries cause no duplicate persisted event IDs or duplicate alerts for identical input; committed state recovers correctly. Sensor downtime, kernel drops and lost in-flight batches are reported as gaps, not promised recoverable. |
| NFR-05 | Detection, local search and alerts continue for at least 24 hours without internet; reconnection syncs outstanding non-expired evidence exactly once in effect. |
| NFR-06 | Local retention/queue caps are enforced with observable degradation, and storage pressure does not crash the daemon or block macOS. |
| NFR-07 | Workers Paid and Free staging measured separately against section 7; Paid operational release requires 24-hour soak; Free labelled supported only on passing its own gate. No nominal quota errors, no Pyloquent bypass. |
| NFR-08 | Default upload contains no raw prompts, source code, environment variables, credentials or raw command-line arguments; automated canary secret test fails on any leak. |
| NFR-09 | Invalid/revoked credentials, forged role headers, IDOR, stale policy versions, invalid signatures, CSRF and malicious XPC messages are rejected. |
| NFR-10 | Supported positive detection fixtures trigger expected rules; negative fixtures and unsupported-capability cases do not silently produce false coverage. |
| NFR-11 | No critical/high known exploitable vulnerability in shipped dependencies or privileged implementation without documented release-blocking decision and remediation. |
| NFR-12 | Installation/uninstallation, OS restart, sensor permission failure, cloud failure, policy expiry and version mismatch produce clear user-facing states and safe recovery. |
| NFR-13 | P95 API wall time ≤1 s at nominal load excluding internet client latency; dashboard useful initial render within 3 s on reference network; no unbounded list responses. |
| NFR-14 | Local and cloud app keyboard navigation, semantic labels, readable severity text, dark/light support; no reliance on colour alone. |
| NFR-15 | Physical iPhone tests verify supported personal and managed modes, offline URL/posture checks, signed policy rejection, capability reporting, protected storage and eventual sync when the OS permits; no unapproved background scheduling assumptions. |
| NFR-16 | Replay of two distinct device alerts produces exactly one reproducible fleet incident; duplicate, delayed, unsupported and expired inputs handled; Pyloquent-only bounded correlation passes supported-profile soak. |
| NFR-17 | M0 workload measurements on real Apple Silicon development Macs: idle, Xcode clean/incremental build, parallel make, npm install including postinstall, pip/brew workflows and coding-agent activity. Record per-event-class sustained/p95/p99/peak EPS, burst duration, loss, CPU/RSS, DB/index/WAL growth and effective retention. Freeze measured replay targets and headroom in ADR before M1 acceptance; repeat on macOS 26.0 and the latest supported 26.x, and qualify new major releases before claiming support. |
| NFR-18 | Two analysts polling 960 times/day, recurrence revisions/storms, retries, midnight and closed-day retention/reconciliation stay within measured profile budgets or show bounded backlog/throttling while local detection continues; prove native Pyloquent batching, actual query counts and D1 rows read/written. |
| NFR-19 | Unenrolled offline-to-online signed updates, permanent manifest history with bounded paged catch-up, and root-signed epoch recovery pass on both platforms; huge signed version rejected; Swift/Python shared golden fixtures match exactly. |
| NFR-20 | Dedicated non-root daemon, authenticated XPC, narrowly scoped self-muting and external-write visibility proven on real macOS; no feedback loop or silent blind spot. |
| NFR-21 | Native CDHash plus bounded privileged SHA-256 enrichment demonstrated on protected home directory native executables; identity changes, queue saturation and unavailable results explicitly reported. No duplicate EXEC-003 occurrence on replay, late enrichment, multiple hash matches or package ancestry. Verify repeat-run aggregation, UTC bucket boundaries, persisted join membership and aliases, stable IDs and cumulative cloud revision updates; run a once-per-minute recurrence for 24 simulated hours and verify 1,440 occurrences, at most 24 alert buckets for one IOC at the default 3,600-second window (aligned 24-hour UTC interval), plus bounded revision traffic. Verify skip policy and preserved CDHash/behavioural evaluation for eligible platform binaries. M0 sets hash latency/coverage budgets separately from immediate event detection. |
| NFR-22 | macOS daemon credential file passes cold boot before login, access denial, atomic rotation and unattended upgrade tests. |
| NFR-23 | iOS listing, screenshots, privacy disclosures and actual personal-mode capabilities match; independently approved distribution before iOS release, not a Mac release dependency. |
| NFR-24 | SEC-FDA-001: on stock macOS 26.0 and latest supported 26.x, verify initial grant, denial, runtime revocation, restart/reconnect, upgrade, cold boot, stale/unknown validation, MDM grant/removal and authorised re-grant. Missing/revoked/unverifiable FDA never yields protected status; observed failure triggers critical HEALTH-001 and status transition within one local processing cycle (target ≤2 s after observation), periodic verification and the predefined SEC-FDA-004 300-second revocation/freshness bound (+≤2 seconds local processing), and sync when available. Test no extra FDA grants, no unsupported bypass, no false inference from unrelated file errors, explicit coverage gaps, offline recovery, and stale dashboard state. Document measured OS revocation latency and any required restart; no unverified immediate-detection promise. |

No numerical detection efficacy claim until evaluated on representative benign and authorised threat simulation workloads. Publish precision/recall on labelled datasets where meaningful, false positives per device-day and coverage by sensor version; avoid invented universal detection rates. Do not market prevention for detect-only releases.

### 11.1 Requirements traceability and baseline control

Requirement IDs label bounded normative groups; every MUST/MUST NOT in the normative body is within an identified group, and every imperative in a group has the same force. Table rows without standalone IDs are subordinate contracts of their enclosing section (identify them by section + stable row key); existing catalogue rule IDs, API route keys and NFR IDs are retained. Do not renumber IDs after this freeze. For a change, add a new ID or version the existing one with a reviewed ADR. A requirement may have multiple independently tested clauses; use test IDs such as `REQ-EPT-001/T01` and record the clause, fixture, platform, result and evidence. The implementation repository must maintain an exact-ID requirements-to-test matrix before release; the following is the initial routing to acceptance gates, not a claim that tests already exist or pass.

| Requirement family | Acceptance gates / evidence owner |
|---|---|
| REQ-PRD, REQ-SCP, REQ-ARC | NFR-05/08/09/10/12/15; product scope and architecture review, MVP checklist |
| REQ-EPT, SEC-FDA-001, SEC-FDA-004 | NFR-01–06/08/09/12/15/17/20–24; endpoint unit/integration and M0 real hardware |
| REQ-DET, DET-EXEC-001–003 | NFR-03–05/08/10/16/19/21; rule golden fixtures, recurrence and late-event tests |
| REQ-CLD | NFR-07–09/13/16/18/22; deployed API/ORM, auth, persistence and quota tests |
| REQ-CAP | NFR-07/13/17/18; measured profile cost and load gates |
| REQ-UPD, UPD-001–005 | NFR-05/09/10/12/19; signature, history, epoch recovery and cross-evaluator fixtures |
| REQ-SEC | NFR-08/09/11/12/20/22/24; threat-model and independent security review |
| REQ-BLD, REQ-TST, REQ-REL, REQ-DONE | Section 12 CI evidence, section 13 milestones and section 14 release checklist; all applicable NFRs |

M0 records exact experiment procedure, environment, results and evidence paths against the relevant requirement IDs, including SEC-FDA-004, privileged hashing, Pyloquent D1 and event volume. No pass based solely on a planned test, simulator or documentation. A failed gate is a blocker for the affected platform/profile; changing a predetermined target requires review, not retrospective reinterpretation. Freeze v1.0 before implementation; M0 results are recorded in ADRs and test evidence, not silently edited into this baseline.

## 12. Test strategy

- **REQ-TST-001** — **Unit:** event decoding, redaction, identity normalisation, ancestry with PID reuse, AST validation, window boundaries, dedup, severity, signature, status transitions, token scope and authorisation.
- **REQ-TST-002** — **Property/fuzz:** malformed JSON, oversized records, ES message version/length boundaries, sequence gaps, duplicate events, out-of-order timestamps, untrusted paths, bounded rules, invalid IPC and upload payloads. Prove parser rejects safely and does not execute input.
- **REQ-TST-003** — **Integration:** GRDB persistence and migrations, transactional outbox, replay, crash/reboot, native Swift ES decoder fixtures, real signed extension on stock macOS, permission/activation failures, sequence loss and IPC retry/overflow, and observed event coverage. Python local Worker and remote staging D1 through Pyloquent only; check schema upgrade from prior versions, concurrent enrolment, duplicate/partial batch and rollback semantics.
- **REQ-TST-004** — **Contract:** golden JSON fixtures shared across Swift, Python and TypeScript; OpenAPI validation; version compatibility, redaction and error mapping. Web tests mock API, never call D1.
- **REQ-TST-005** — **End-to-end:** install → sensor health → safe synthetic detection → local alert → enrol → cloud upload → dashboard → disposition → revoke → offline operation. Add quota exhaustion, failed policy verification and lost network cases.
- **REQ-TST-006** — **Security:** threat-model review, dependency/SBOM audit, static analysis, secrets scan, signed release validation, independent review of privileged IPC and cloud authentication. Test malicious telemetry and API abuse. Use only controlled environments and benign fixtures; no harmful payloads in repository.
- **REQ-TST-007** — **Mobile and fleet:** test real iPhones, supported supervision modes, permission denial/revocation, provider failure, VPN conflicts, offline rules, extension resource caps, foreground/background sync, privacy and battery. Test fleet dedup, distinct-device correlation, late evidence, retention, capability mismatch and quota-limited catch-up.
- **REQ-TST-008** — **macOS FDA:** SEC-FDA-001/NFR-24 real-device tests cover personal System Settings onboarding, MDM profile grant/removal, FDA denial/revocation/re-grant, extension replacement, pre-login reboot, sensor/daemon failure, stale validation, offline critical health event persistence, cloud reconnection and no false protected state. Test that the non-root daemon/UI/CLI still operate without FDA, unrelated file denial does not falsely prove global FDA loss, and no probe collects private content.
- **REQ-TST-009** — **Detection QA:** every enabled rule has positive/negative/coverage fixtures and reviewer. Test benign workflows including Xcode builds, Homebrew upgrades, npm installs and approved coding agents. Suppressions must expire and be auditable.
- **REQ-TST-010** — **Operations:** backup/restore drill, migration failure recovery, credential rotation, key rotation, signed release rollback, upgrade with retained local data.

**REQ-TST-011** — CI gates: format/lint/type checks for all languages; unit and contract tests; Pyloquent exclusivity static check; secret and dependency scan; rule schema and fixture tests; signed build/release checks. Protected branches and human review for changes to daemon, auth, DB, policy or response paths. Agent-generated code is subject to identical controls; no automatic merge of privileged code.

## 13. Milestones and implementation order

| Phase | Deliverables | Exit gate |
|---|---|---|
| M0 — Feasibility | Apple entitlement and signed native Swift ES extension spike including mandatory FDA lifecycle and MDM templates (SEC-FDA-001), iOS personal posture/share-extension and optional managed provider feasibility/signing, real workload and self-muting measurements, non-root daemon and cold-boot credentials, protected-path hashing/CDHash and cache/race testing, Pyloquent fork/D1 migrations + atomic native batch + bound-parameter and closed-day summary spike, iOS claims/review feasibility, Free/Paid CPU and cost measurements | Signed native extension runs on stock macOS with approvals and verified FDA onboarding/revocation/recovery against SEC-FDA-004; iOS personal explicit checks/posture demonstrated on physical stock devices; optional providers independently gated; real workload establishes coverage and retention; non-root daemon and exclusive ORM path pass; Paid CPU budget passes, Free support conditional on its own gate. Failure blocks the affected platform/profile release, not a third-party fallback; shared security failures block both. iOS approval does not block an otherwise qualified Mac release. |
| M1 — Endpoint core | Typed events, first-party ES extension, test-only replay, authenticated XPC, GRDB, health, process correlation, iOS shared core and Security Companion app/provider | NFR-02/04/20/21/22/24 and capability tests pass |
| M2 — Detection and local UI | DSL, YAML compiler, default macOS/iOS rule catalogue, alert store, SwiftUI investigation, local CLI | Rule fixtures, redaction, UX and latency gates pass |
| M3 — Cloud backend | Python Worker, Pyloquent models/repositories/migrations, authentication, enrolment, ingestion, retention, policy verification, bounded fleet incident correlation | Deployed staging integration and security gates pass |
| M4 — Web dashboard | Unified fleet UI, macOS/iOS posture, incidents, alerts, notes, status, settings, audit, role tests | End-to-end flow and accessibility pass |
| M5 — Release hardening | Signed macOS installer and independently approved iOS distribution, recovery, docs, soak, independent review | Per-platform and shared applicable NFRs pass; release independently, publish actual availability and limitations |
| M6 — Later features | Expanded native coverage, validated macOS prevention, additional network providers, fleet anomaly detection, local AI | Separate reviewed requirements and feasibility gates |

Parallelise endpoint and cloud work after applicable M0 contracts are frozen. Track Mac and iOS workstreams separately; a mobile-only M0 failure does not prevent Mac milestones progressing. Do not build P1/P2 capabilities into MVP critical path. No timeline estimates without staffing and actual M0 results.

## 14. Definition of done for MVP

The following checklist defines combined programme completion, not a single coupled release. Mac release requires shared and Mac items; iOS release requires shared and iOS items. App Review or mobile-only failures do not delay qualified Mac release. Publish platform availability separately.

- [ ] **REQ-DONE-001** — Swift-only Hachiman endpoint including first-party ES extension builds and operates on supported stock macOS with its own approved entitlement and permissions; no external EDR or telemetry agent is installed or required.
- [ ] **REQ-DONE-002** — SEC-FDA-001 and NFR-24 pass: sensor-only mandatory FDA, guided onboarding, authorised MDM templates, runtime validation, critical failure reporting, stale dashboard state and verified recovery; no FDA-less protection claim.
- [ ] **REQ-DONE-003** — First-party Swift iOS Security Companion operates on physical stock iPhones with documented posture, local URL checks, explicit-check coverage, signed rules and capability-dependent alerts; approved distribution and permissions verified.
- [ ] **REQ-DONE-004** — YAML rules are compiled and signed; local evaluation works offline on both platforms; fleet correlation is bounded and separate.
- [ ] **REQ-DONE-005** — Unified console correlates enrolled Mac and iPhone alerts via Pyloquent only; duplicate and delayed events do not create duplicate incidents.
- [ ] **REQ-DONE-006** — Real sensor capabilities are visible; unsupported event classes never masquerade as monitored.
- [ ] **REQ-DONE-007** — Local EDR works offline, records events, evaluates enabled rules and provides investigation UI.
- [ ] **REQ-DONE-008** — Cloud enrolment optional; authenticated devices send only bounded, redacted alert evidence and health.
- [ ] **REQ-DONE-009** — Python Worker + Pyloquent native D1 integration is verified in deployed Paid staging and evaluated independently on Free, including Pyloquent-managed migrations, native batching and parameter counts, closed-day summaries, bounded live counts, auth and cleanup.
- [ ] **REQ-DONE-010** — Repository contains no cloud DB bypass, direct binding queries or alternate ORM.
- [ ] **REQ-DONE-011** — Dashboard supports device status, alert filtering/disposition, signed policies and role-checked audit; no remote shell.
- [ ] **REQ-DONE-012** — Public signed update channel, full-history long-offline catch-up and root-signed key-epoch recovery verified for unenrolled and enrolled installations; cross-evaluator golden tests pass.
- [ ] **REQ-DONE-013** — Real machine event-volume/retention and privileged hashing measurements, self-muting, non-root daemon and cold-boot credential gates pass.
- [ ] **REQ-DONE-014** — All applicable NFRs/security gates and 24-hour nominal-load soak pass.
- [ ] **REQ-DONE-015** — Release is signed/notarised as required, with installation, uninstall, upgrade, recovery and privacy documentation.
- [ ] **REQ-DONE-016** — Licence notices, dependency versions, SBOM, coverage matrix, known limitations and disclosure process are published.

## 15. Open decisions, blockers and explicit assumptions

1. **Pyloquent production compatibility:** published documentation describes native D1 support. Actual migration, concurrency, atomic batching, authentication overhead and CPU compatibility are not verified by this document. M0 is a hard gate; fix Pyloquent rather than circumvent it.
2. **Cloud profiles:** Workers Paid is recommended for operational deployment ($5/month base, metered overages); Free is conditional evaluation/personal support. Both capacity and costs are estimates until measured; no hard billing cap implied. Cloud loss never disables local detection.
3. **Apple signing/entitlements:** native ES entitlement and verified mandatory sensor FDA lifecycle are M0/MVP release gates; Developer ID distribution, required permissions and optional iOS and macOS NetworkExtension capabilities require appropriate approvals and signing setup. Apple Developer Program membership and an optional custom domain may incur cost outside the Workers subscription.
4. **Native coverage:** exact ES event availability, message versions, loss behaviour, permissions and overhead require M0 validation on stock macOS. Hachiman P0 primarily provides detection, investigation and central visibility; active macOS prevention and network-flow monitoring are not included until separately validated. Live telemetry cannot be backfilled after sensor downtime.
5. **Defaults chosen without explicit direction:** provisional name, Apache-2.0, React/Tailwind, single-installation topology, role model, retention windows, ten-device target, and alert-only macOS MVP (iOS Security Companion (personal mode); optional managed filtering separately gated). Review before implementation. macOS 26.0 minimum is explicitly approved despite excluding macOS 15.4+ Sequoia hosts with the required events; iOS 26.0 remains the selected mobile baseline. The controlled Pyloquent fork, private daemon credential file, closed UTC receipt-day summaries and independent release gates are explicit implementation decisions.
6. **iOS:** The security companion is mandatory in the combined P0 programme, not a dashboard-only app; its independent approval gate does not block Mac release. Personal P0 is posture and explicit URL/domain checks; no continuous network monitoring. PIR URL Filter excluded; optional managed network providers have separate entitlement, supervision and approval gates. App distribution remains unverified. No desktop-class endpoint visibility or guaranteed continuous background telemetry. Fleet correlation is P0; statistical anomaly detection and macOS active containment remain later phases.
7. **Freeze decisions:** v1.0 selects permanent manifest history and epoch-only offline-root ceremonies, a 300-second FDA freshness/revocation target, a 3,600-second production EXEC-003 dedup window and bounded occurrence revision uploads. These are pre-test engineering decisions, not measurements. No routine SHA-256 of verified Apple platform binaries on the sealed system volume.
8. **Deployment:** this document specifies deployment; no code, cloud account, Apple certificate or deployed service has been provisioned or tested. Production changes require explicit authorisation.

## 16. References (primary documentation)

- Apple Endpoint Security: https://developer.apple.com/documentation/endpointsecurity
- Apple native system extension sample: https://developer.apple.com/documentation/endpointsecurity/monitoring-system-events-with-endpoint-security
- Apple ES client creation and permissions: https://developer.apple.com/documentation/endpointsecurity/es_new_client(_:_:)
- Apple PPPC and System Policy All Files: https://support.apple.com/en-asia/guide/deployment/dep38df53c2a/web
- Apple MDM payload list and installation restrictions: https://support.apple.com/en-gb/guide/deployment/dep01d95140c/web
- Apple ES permission failure: https://developer.apple.com/documentation/endpointsecurity/es_new_client_result_err_not_permitted
- Apple ES sequence counters: https://developer.apple.com/documentation/endpointsecurity/es_message_t/seq_num and https://developer.apple.com/documentation/endpointsecurity/es_message_t/global_seq_num
- Apple ES authorisation deadlines: https://developer.apple.com/documentation/endpointsecurity/es_message_t/deadline
- Apple Endpoint Security entitlement: https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.endpoint-security.client
- Apple NetworkExtension: https://developer.apple.com/documentation/networkextension
- Apple provider deployment restrictions: https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment
- Apple expected packet tunnel uses: https://developer.apple.com/documentation/technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers
- Apple App Review: https://developer.apple.com/app-store/review/guidelines/
- GRDB: https://github.com/groue/GRDB.swift
- Pyloquent package documentation and D1 native binding: https://pypi.org/project/pyloquent/
- Python Workers: https://developers.cloudflare.com/workers/languages/python/
- D1 Python integration/runtime context (not an approved alternative DB interface): https://developers.cloudflare.com/d1/examples/query-d1-from-python-workers/
- Workers limits and pricing: https://developers.cloudflare.com/workers/platform/limits/ and https://developers.cloudflare.com/workers/platform/pricing/
- D1 limits and pricing: https://developers.cloudflare.com/d1/platform/limits/ and https://developers.cloudflare.com/d1/platform/pricing/
- D1 migration context: https://developers.cloudflare.com/d1/reference/migrations/ (implementation must use Pyloquent-managed path)
- Workers Static Assets: https://developers.cloudflare.com/workers/static-assets/
- MITRE ATT&CK: https://attack.mitre.org/

- Apple URL filter and PIR setup: https://developer.apple.com/documentation/NetworkExtension/filtering-traffic-by-url
- Apple URL filter coverage: https://developer.apple.com/documentation/NetworkExtension/NEURLFilterManager
- Apple WWDC URL filtering / OHTTP / Privacy Pass: https://developer.apple.com/videos/play/wwdc2025/234/
- Apple DNS settings: https://developer.apple.com/documentation/networkextension/nednssettingsmanager
- Primary ES SDK availability source: installed Apple Xcode macOS SDK `System/Library/Frameworks/EndpointSecurity.framework/Headers/ESTypes.h` and `ESMessage.h`. M0 must archive Xcode build/SDK version and relevant availability declarations (resolve with `xcrun --sdk macosx --show-sdk-path`); these headers have not been inspected in this specification’s non-macOS editing environment. Verify event constants and deployment annotations rather than relying on third-party mirrors.
- Apple ES code identity: https://developer.apple.com/documentation/endpointsecurity/es_process_t/cdhash and https://developer.apple.com/documentation/endpointsecurity/es_event_exec_t/target
- D1 invocation limits, native batch accounting and bound parameters: https://developers.cloudflare.com/d1/platform/limits/ ; individual statements in analytics: https://developers.cloudflare.com/d1/observability/find-expensive-queries/
- D1 Free enforcement from September 2026: https://developers.cloudflare.com/changelog/post/2026-09-01-d1-free-tier-limit-enforcement/

End of specification.
