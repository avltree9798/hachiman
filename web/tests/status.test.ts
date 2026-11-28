import { describe, expect, it } from "vitest";
import { deviceStatus } from "../src/lib/status";

const base = { platform: "macos", liveness: "live", current_protection: "protected", last_reported_protection: "protected", receipt_age_seconds: 60, reason: null, fda_state: "granted" } as const;

describe("deviceStatus", () => {
  it("shows protected only when the server says current protection is fresh", () => {
    const s = deviceStatus({ ...base });
    expect(s.label).toBe("Protected (detection only)");
    expect(s.tone).toBe("ok");
  });

  it("never shows protected for expired FDA verification", () => {
    const s = deviceStatus({ ...base, current_protection: "unknown", reason: "permission_verification_expired" });
    expect(s.label).toMatch(/unknown/i);
    expect(s.detail).toMatch(/Last reported protected/);
    expect(s.tone).not.toBe("ok");
  });

  it("stale heartbeat renders as stale/unknown with receipt age", () => {
    const s = deviceStatus({ ...base, liveness: "stale", current_protection: "unknown", receipt_age_seconds: 3600 });
    expect(s.label).toBe("Stale: status unknown");
    expect(s.detail).toMatch(/60 min ago/);
  });

  it("revoked and never-seen devices are unknown", () => {
    expect(deviceStatus({ ...base, liveness: "revoked", current_protection: "unknown" }).label).toBe("Revoked");
    expect(deviceStatus({ ...base, liveness: "never", current_protection: "unknown", receipt_age_seconds: null }).label).toMatch(/unknown/i);
  });

  it("shows iOS threat-defence risk without FDA wording", () => {
    const ok = deviceStatus({ ...base, platform: "ios", fda_state: "not_applicable", reason: null });
    expect(ok.label).toBe("No issues found");
    expect(ok.detail).not.toMatch(/Full Disk Access/);
    const risky = deviceStatus({ ...base, platform: "ios", current_protection: "degraded", last_reported_protection: "degraded",
      fda_state: "not_applicable", reason: "network.tls_interception,device.no_passcode" });
    expect(risky.label).toBe("At risk");
    expect(risky.tone).toBe("warn");
    expect(risky.detail).toContain("Encrypted traffic intercepted; No passcode set");
  });
});

describe("reason wording", () => {
  it("translates reason codes into plain language", () => {
    const s = deviceStatus({ ...base, current_protection: "unprotected", last_reported_protection: "unprotected", reason: "fda_missing,ipc_disconnected" });
    expect(s.detail).toContain("Full Disk Access not granted to the sensor; Sensor disconnected from the daemon");
    expect(s.detail).not.toContain("fda_missing");
  });
});
