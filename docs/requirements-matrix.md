# Requirements → tests (initial routing; see M0 checklist for unverified gates)

| Requirement | Evidence (automated) | Status |
|---|---|---|
| REQ-DET-001/002/003/004 | `rules/compiler/tests/test_strict_yaml.py`, `test_compiler.py`, `test_evaluator.py`, `test_golden.py`; Swift `GoldenVectorTests`, `RuleDecoderTests` | passing (parity in Swift and Python) |
| REQ-DET-005/006/008/010 | `test_catalog.py`; Swift `CatalogTests`; fixture-digest rejection in both compilers | passing |
| DET-EXEC-001/002/003, NFR-21 (logic) | Swift `AlertStoreTests` (1440 runs → 24 alerts, replay, aliases, split, coalesced revisions); `PipelineTests` (late SHA-256 join) | passing; real-sensor part is M0 |
| SEC-FDA-001, REQ-EPT-019..022, HEALTH-001 | Swift `ProtectionStatusTests`, `HealthEpisodeTests`; web `status.test.ts`; cloud `derive_status` tests | logic passing; revocation timing is M0 |
| REQ-EPT-006/008/009 | `IPCTests` (gaps, duplicates, kernel seq), `ProcessGraphTests`, `NormalizerTests` | passing; ES projection compiles against SDK, runtime is M0 |
| REQ-EPT-008a | `PipelineTests.selfGeneratedFileEvents…` (pre-persistence guard) | partial; ES muting is M0 |
| REQ-EPT-012/013/013a | `ExecutableHasherTests` (real filesystem: symlinks, replacement, modification, sealed-volume skip, cache revalidation) | passing |
| REQ-EPT-027/028/029, REQ-EPT-032 | `PrivateFilesTests`, `CredentialStoreTests`, store retention | passing; installer and cold boot are M0 |
| REQ-EPT-034, REQ-DET-013 | `IPCTests.UIProtocolTests`, `UIRequestHandlerTests` (authZ, CSV formula escaping) | passing |
| UPD-001..005, NFR-19 | `cloud/tests/test_policy_chain.py`, Swift `PolicyChainTests` (shared fixture), `test_policies.py`, `test_sign_tool.py` | passing |
| REQ-CLD-002/005/008/017 | `test_migrations.py`, `test_lint_pyloquent.py`, ingestion/policy tests via D1 binding emulator | passing locally; deployed D1 is M0 |
| REQ-CLD-011/012/013 | `test_auth.py`, `test_enrolment.py` (including concurrent replay guard), `test_api.py` (RBAC, CSRF, spoofed headers, 429) | passing |
| REQ-CLD-014/018/019 | `test_ingestion.py`, `SyncTests` | passing |
| REQ-CLD-021/022, NFR-16 | `test_correlation.py` (replay → exactly one incident) | passing |
| REQ-CAP-005..008 | `test_alerts_overview.py` (closed-day rollup, CAS, bounded counts, read budget) | passing against the emulator; real D1 metering is M0 |
| REQ-CLD-024..027, NFR-14 | `web/tests/*` (status wording, XSS, CSRF headers, polling) | passing |
| NFR-08 | `NormalizerTests.uploadSnapshotIsAllowlistedAndRedacted` (canary) | passing |
| NFR-11 | `npm audit` 0 vulnerabilities; Python and Swift dependencies pinned | passing at time of writing |
