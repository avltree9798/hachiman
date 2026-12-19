# Plan: turning on Endpoint Security (ES)

Apple granted team W6RB25ZNB7 the Endpoint Security entitlement on 2026-12-17.
This plan covers what changes now. Nothing in it is built yet; it needs your approval.

## 1. What already exists (audit)

| Piece | State |
|---|---|
| ES sensor (`HachimanSensor`, `Apps/HachimanSensorExtension`) | Written, never run on a real Mac. A notification-only system extension. It subscribes to process exec/fork/exit, file create/rename/unlink/modified-close, login items (BTM), XProtect detected/remediated, Gatekeeper override and TCC (privacy permission) changes. It hashes executables in a bounded worker, sends batches to the daemon and acknowledges them only after they're stored. It tracks dropped events and checks Full Disk Access every 4 minutes. |
| Packaging | `scripts/build-macos-app.sh TEAM --with-es` builds Hachiman.app with the real entitlement (the `Release` config). The default `Release-NoES` config ships without it. The app activates the sensor and network filter as system extensions. |
| Daemon side | `SensorMessageRouter` already takes `event_batch`, `hash_enrichment` and `health` messages from the sensor, and feeds the same detection pipeline the polling sources use. |
| Rules | 25 rules. With a real sensor, these come alive: the process rules (EXEC-001/003/010-012, CRED-*, DEF-*, DISC-001), the file rules, and the XProtect/Gatekeeper/TCC rules (SEC-001..003, which had no data source until now). |
| Spec limits | REQ-EPT-004: no AUTH (blocking) subscriptions in the first release. REQ-EPT-024: blocking needs an explicit response matrix, deadlines honoured, allow on any internal error, a local opt-in and an independent review. REQ-EPT-026: command lines not captured by default. |
| Signing probe | See section 6: the result of building with the real entitlement today. |

## 2. Proposed work, in order

### Phase A: get the sensor running on this Mac (no new features)
1. Build Hachiman.app with `--with-es`, move it to /Applications, approve the system extension, and grant Full Disk Access to the sensor.
2. Check, live: the ES client starts; all mandatory subscriptions are active; events reach the daemon; nothing is dropped under normal load; the Mac page shows **protected**; turning Full Disk Access off is detected within 5 minutes.
3. **Built (2026-12-19).** Stop double counting. When the sensor reports healthy, the daemon pauses the 3-second process poller (and its own login-item polling), and turns it back on if the sensor goes unhealthy. Otherwise every process would be seen twice.
4. Command lines from ES (`es_exec_arg`), evaluated in memory only, so the 11 behaviour rules also catch short-lived processes. **Decision 1 below.**

### Phase B: detections that only ES makes possible (notification only, no blocking)
5. **Built (2026-12-19), not yet run on a real Mac.** **Credential theft by file access** (the strongest Mac stealer signal). Watch file opens of browser password/cookie stores (Chrome, Brave, Edge, Firefox, Safari), Keychain files, crypto-wallet folders, SSH keys and Telegram/Discord tokens, by any process that isn't that app itself. New rules CRED-010..013. ES `NOTIFY_OPEN` with *target path* muting means only those paths generate events, so volume stays low.
6. **Real-time persistence**: writes into LaunchAgents/LaunchDaemons and shell profiles (`.zshrc`, `.zprofile`), and periodic and cron folders, by unusual processes (PERS-003).
7. **Defence evasion**: deleting or renaming Hachiman's own files or processes, unloading launchd jobs, and clearing logs (TAMPER-003). Process injection signals (`NOTIFY_GET_TASK`, `NOTIFY_REMOTE_THREAD_CREATE` on other processes) via ES (DEF-010).
8. Mute rules and allowlists so Hachiman and Apple's own high-volume processes don't flood the pipeline, with event-loss accounting kept honest.

### Phase C: prevention (AUTH events), off by default, opt-in per group
9. **Block known-bad executables before they run**: AUTH_EXEC denied when the CDHash, or the SHA-256 from the hash cache, is on the malware list or an admin's "blocked executables" list (the same hashes as Contain executable). Never for Apple platform binaries or Hachiman itself. Answered well inside the ES deadline; **allow on any error or timeout**, with a health alert. **Decision 2.**
10. **Tamper protection**: AUTH_SIGNAL / AUTH_UNLINK / AUTH_RENAME deny killing or deleting Hachiman's processes and files, except through the signed uninstall path (`sudo hachimanctl uninstall` plus a console-approved token). **Decision 3.**
11. **USB / removable storage control**: AUTH_MOUNT on removable volumes, with modes allow / read-only / block, and allowlisting by device vendor/product/serial. **Decision 4.**
12. A local kill switch (`sudo hachimanctl prevention off`) that turns all blocking off at once, in case something goes wrong.

### Phase D: rollout to other Macs
13. A Developer ID signed and notarised build of Hachiman.app with the ES entitlement, plus a Developer ID provisioning profile. Apple Development builds only run on Macs registered to your account. **Decision 5.**
14. The release workflow builds and notarises the app, and self-update covers the app and its system extensions (today it updates only the daemon, CLI and responder).
15. An MDM configuration profile (system extension allowlisting, Full Disk Access via PPPC), so managed Macs need no clicks.

## 3. Decisions I need from you

1. **Command lines.** The spec says command lines aren't captured by default. The 11 behaviour rules already read them in memory only (never stored or uploaded) from the poller. Keep that with ES, or switch to a per-group opt-in?
2. **Blocking scope.** Which to build: (a) known-malware hashes only; (b) plus the admin blocked-executables list; (c) plus "unsigned programs from Downloads" (high false-positive risk; I'd advise against it).
3. **Tamper protection.** Should even a local admin (sudo) need a console-approved token to stop or uninstall Hachiman? That's stronger, but if the console is unreachable, the only recovery is booting into recovery mode.
4. **USB control.** Wanted now? Default mode?
5. **Other Macs.** Is this Mac-only for now (Apple Development signing is fine), or do you want Developer ID + notarisation for a fleet (needs a Developer ID Application certificate and notary credentials in your keychain)?
6. **Spec deviation.** Prevention (Phase C) goes beyond the spec's "no AUTH in the first release" and needs an independent review. Proceed with blocking off by default and opt-in per group, or keep Phase C for later?

## 4. Risks

- **AUTH handlers can hang a Mac** if they block or deadlock. Mitigations: decisions use only in-memory data; a hard deadline margin; allow on timeout; a cache of decisions; a kill switch; and long soak testing on this Mac before any other Mac.
- **Event volume**: file opens and writes are the busiest ES events. Mitigations: path-targeted muting, bounded queues and dropped-event accounting.
- **Full Disk Access revocation and system-extension approval** need the user (or MDM) and can't be automated without MDM.

## 5. Estimated order of delivery

Phase A, then B (each rule with fixtures and live validation on this Mac), then C (only after your decisions; soak-tested), then D.

## 6. Signing probe (2026-12-17)

`scripts/build-macos-app.sh W6RB25ZNB7 --with-es` failed before signing, for two reasons on this Mac:

1. **Xcode isn't signed in to your Apple developer account** ("missing Xcode-Token" for anthonyviriya98@gmail.com, "No Accounts").
   Without that, Xcode can't create provisioning profiles.
2. As a result, **no profiles exist yet** for `uk.co.avltree9798.hachiman.app` or `uk.co.avltree9798.hachiman.sensor`.
   The network-filter app was never built either.

To unblock Phase A (yours to do, about 5 minutes):
- Xcode › Settings › Accounts: sign in with your Apple ID, select team W6RB25ZNB7.
- developer.apple.com › Certificates, Identifiers & Profiles › Identifiers › `uk.co.avltree9798.hachiman.sensor`
  (create it if absent) › Capabilities / Capability Requests: enable **Endpoint Security**. Granted ES is a
  *managed capability*: it must be ticked on the App ID before any profile can carry it.
- Then rerun `scripts/build-macos-app.sh W6RB25ZNB7 --with-es`. I'll verify the sensor's embedded profile and
  entitlements before anything is installed.
