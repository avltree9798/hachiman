export interface StatusInput {
  platform: string; liveness: string; current_protection: string; last_reported_protection: string;
  receipt_age_seconds: number | null; reason: string | null; fda_state: string | null;
}
const REASONS: Record<string, string> = {
  fda_missing: "Full Disk Access not granted to the sensor",
  fda_revoked: "Full Disk Access was revoked",
  fda_unknown: "Full Disk Access state unknown",
  fda_verification_stale: "Full Disk Access verification is stale",
  permission_verification_expired: "Full Disk Access verification expired",
  extension_not_installed: "Sensor extension not installed",
  extension_awaiting_approval: "Sensor extension awaiting approval",
  extension_denied: "Sensor extension denied",
  extension_disabled: "Sensor extension disabled",
  es_not_privileged: "Sensor lacks the privileges Endpoint Security needs",
  es_client_failed: "Sensor couldn't start Endpoint Security",
  no_health_evidence: "Sensor isn't installed or hasn't reported yet",
  es_not_entitled: "Build lacks the Endpoint Security entitlement",
  sensor_stopped: "Sensor stopped",
  sensor_health_stale: "Sensor not reporting",
  ipc_disconnected: "Sensor disconnected from the daemon",
  mandatory_subscription_missing: "Required event coverage missing",
  event_loss_elevated: "Elevated event loss",
  hash_coverage_low: "Low executable-hash coverage",
  heartbeat_stale: "Heartbeat overdue",
  "network.tls_interception": "Encrypted traffic intercepted",
  "network.proxy": "Web proxy configured",
  "network.open_wifi": "On open Wi-Fi",
  "device.no_passcode": "No passcode set",
  "device.jailbreak_likely": "Device integrity compromised",
  "device.instrumentation": "Code injection detected",
  "device.integrity_anomaly": "Possible jailbreak artefact",
  "device.debugger_attached": "Debugger attached",
  "web.safari_protection_off": "Safari web protection off",
  "device.hiding_detected": "Jailbreak hiding tool detected",
  "device.tweak_injection": "Code injection into apps",
  "device.system_hooks": "System functions hooked",
  "device.sandbox_broken": "App sandbox broken",
  "device.code_signature_invalid": "App code signature invalid",
  app_integrity_failed: "App integrity check failed: this report may not come from the genuine app",
  app_integrity_unverified: "App integrity not yet verified (update and open the Hachiman app)",
};
export function reasonText(code: string | null): string | null {
  if (!code) return null;
  return code.split(",").map((c) => REASONS[c] ?? c.replace(/_/g, " ")).join("; ");
}

export interface StatusView { label: string; detail: string; tone: "ok" | "warn" | "unknown" }

function age(s: number | null): string {
  if (s === null) return "never";
  if (s < 120) return `${s} s ago`;
  if (s < 7200) return `${Math.round(s / 60)} min ago`;
  return `${Math.round(s / 3600)} h ago`;
}

/** Dashboard wording rules (REQ-CLD-024/025): only fresh server-derived
 *  evidence may read as protected. Everything else is labelled stale/unknown,
 *  with the last report shown as history. */
export function deviceStatus(d: StatusInput): StatusView {
  const last = `Last reported ${d.last_reported_protection} · received ${age(d.receipt_age_seconds)}`;
  if (d.liveness === "revoked") return { label: "Revoked", detail: "Credentials revoked", tone: "unknown" };
  if (d.liveness === "never") return { label: "No report yet: status unknown", detail: "No heartbeat received", tone: "unknown" };
  if (d.liveness === "stale") return { label: "Stale: status unknown", detail: `${last}. A stopped agent can't report.`, tone: "unknown" };
  if (d.platform === "ios") {
    const received = `Last scan received ${age(d.receipt_age_seconds)}`;
    if (d.current_protection === "degraded") return { label: "At risk", detail: `${received}${d.reason ? ` · ${reasonText(d.reason)}` : ""}`, tone: "warn" };
    return { label: "No issues found", detail: `${received}. Mobile threat defence checks passed.`, tone: "ok" };
  }
  if (d.current_protection === "protected") return { label: "Protected (detection only)", detail: last, tone: "ok" };
  if (d.current_protection === "degraded") return { label: "Degraded monitoring", detail: last, tone: "warn" };
  if (d.current_protection === "unprotected") return { label: "Not protected", detail: `${last}${d.reason ? ` · ${reasonText(d.reason)}` : ""}`, tone: "warn" };
  const why = reasonText(d.reason) ?? "no fresh evidence";
  return { label: "Current status unknown", detail: `${last} · ${why}`, tone: "unknown" };
}
