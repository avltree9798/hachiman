# Hachiman Endpoint (八幡)

An open-source macOS EDR sensor and agent, an iOS Security Companion, and a self-hostable Cloudflare fleet dashboard, built to [SPEC v1.0](docs/). Licence: Apache-2.0.

> **Status: pre-M0 engineering baseline.** It is built and tested, but it has
> not been signed, notarised, approved by Apple or deployed. It is not an
> operational EDR until the gates in
> [docs/operations/m0-checklist.md](docs/operations/m0-checklist.md) pass. P0
> provides detection and investigation only: no prevention, no remote shell,
> no automatic response.

## Layout
| Path | What |
|---|---|
| `endpoint/` | Swift 6 package (macOS/iOS 26+, strict concurrency): domain, rules evaluator, crypto/policy chain, normaliser, correlation, GRDB store, sync, IPC, ES sensor, daemon core, `hachimand`, `hachiman` CLI |
| `endpoint/Apps/` | SwiftUI macOS app, ES system extension, iOS Security Companion, Share extension (XcodeGen: `project-macos.yml`, `project-ios.yml`) |
| `endpoint/Installer/` | launchd daemon plist (non-root `_hachiman`), PPPC and system-extension MDM **templates** |
| `rules/` | YAML rules, strict YAML→AST compiler, Python reference evaluator, golden vectors, catalogue fixtures |
| `cloud/` | Cloudflare Python Worker: native router, Access/OIDC auth, enrolment, idempotent ingestion, policies, fleet correlation, retention. All D1 access goes through Pyloquent |
| `web/` | React + TypeScript + Tailwind dashboard |
| `contracts/` | Event/alert/policy JSON Schemas, OpenAPI (with drift tests) |

## Build and test
```sh
python3.13 -m venv .venv && .venv/bin/pip install pyloquent==0.5.2 pyyaml==6.0.2 pytest==8.3.4 pytest-asyncio==0.24.0 aiosqlite cryptography
(cd rules/compiler && ../../.venv/bin/pytest -q -p no:asyncio)   # 176 tests
(cd cloud && ../.venv/bin/pytest -q)                              # 194 tests
(cd web && npm ci && npx vitest run && npx vite build)           # 24 tests
(cd endpoint && swift test)                                       # 127 Swift tests (plus parametrised cases)
(cd endpoint && xcodegen generate --spec project-macos.yml && xcodebuild -project HachimanApp.xcodeproj -scheme HachimanApp CODE_SIGNING_ALLOWED=NO build)
```
Regenerate derived artefacts with `scripts/build_rules.py`, `scripts/vendor_rules.py` and `scripts/make_policy_fixtures.py`; CI fails if they are stale.

## Key design points
- **Cross-language parity:** the Swift and Python evaluators run the same hand-authored golden vectors and catalogue fixtures. The signed-update verifiers share one fixture chain.
- **Never falsely "protected":** the local status needs fresh FDA evidence (≤300 s), live ES subscriptions and a fresh sensor heartbeat. The dashboard derives current protection from server receipt times only.
- **Exactly-once execution counting:** occurrences are unique per original exec event; fixed UTC buckets; typed IOC aliases; deterministic split handling; cumulative, coalesced cloud revisions.
- **Privilege separation:** a root sensor (ES and FDA only), a non-root daemon (DB, detection, sync), and an unprivileged UI and CLI behind code-signing-authenticated, allowlisted XPC.

See [docs/architecture](docs/architecture) for the ADRs and [docs/requirements-matrix.md](docs/requirements-matrix.md) for traceability.
