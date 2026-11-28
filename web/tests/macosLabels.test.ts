import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { COVERAGE_LABELS } from "../src/lib/findings";
import { deviceStatus, reasonText } from "../src/lib/status";

const swift = readFileSync(resolve(__dirname, "../../endpoint/Sources/HachimanDaemonCore/ProtectionStatus.swift"), "utf8");
const reasonEnum = swift.slice(swift.indexOf("enum ReasonCode"), swift.indexOf("}", swift.indexOf("enum ReasonCode")));
const daemonReasons = [...reasonEnum.matchAll(/case \w+ = "([a-z_]+)"/g)].map((m) => m[1]!);

describe("macOS wording", () => {
  it("has plain-English text for every reason code the daemon can send", () => {
    expect(daemonReasons.length).toBeGreaterThan(10);
    for (const code of daemonReasons) expect(reasonText(code), code).not.toBe(code.replace(/_/g, " "));
  });

  it("labels every coverage key the daemon reports", () => {
    const required = ["NOTIFY_EXEC", "NOTIFY_FORK", "NOTIFY_EXIT", "NOTIFY_BTM_LAUNCH_ITEM_ADD", "NOTIFY_BTM_LAUNCH_ITEM_REMOVE",
      "NOTIFY_XP_MALWARE_DETECTED", "NOTIFY_XP_MALWARE_REMEDIATED", "NOTIFY_GATEKEEPER_USER_OVERRIDE", "NOTIFY_TCC_MODIFY"];
    const keys = [...required.map((s) => "es." + s.toLowerCase().replace(/^notify_/, "")),
      "sensor.extension", "sensor.es_client", "sensor.fda", "sensor.ipc", "sensor.session"];
    for (const k of keys) expect(COVERAGE_LABELS[k], k).toBeTruthy();
  });

  it("shows a live unprotected Mac as not protected with its reason", () => {
    const v = deviceStatus({ platform: "macos", liveness: "live", current_protection: "unprotected", last_reported_protection: "unprotected",
      receipt_age_seconds: 3, reason: "no_health_evidence", fda_state: "unknown" });
    expect(v.label).toBe("Not protected");
    expect(v.detail).toContain("Sensor isn't installed or hasn't reported yet");
  });
});

describe("iOS app integrity wording", () => {
  it("explains unverified and failed integrity", () => {
    expect(reasonText("app_integrity_failed")).toBe("App integrity check failed: this report may not come from the genuine app");
    expect(reasonText("app_integrity_unverified")).toBe("App integrity not yet verified (update and open the Hachiman app)");
    const v = deviceStatus({ platform: "ios", liveness: "live", current_protection: "degraded", last_reported_protection: "protected",
      receipt_age_seconds: 5, reason: "app_integrity_failed", fda_state: null });
    expect(v.label).toBe("At risk");
    expect(v.detail).toContain("App integrity check failed");
  });
});
