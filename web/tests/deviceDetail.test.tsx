import "@testing-library/jest-dom/vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DeviceDetail } from "../src/pages/DeviceDetail";

const ID = "6f1c102b-0000-4000-8000-0000000000a4";
const base = {
  id: ID, label: null, os_version: "26.1", agent_version: "1.0.0", status: "active", last_seen_at: new Date().toISOString(),
  policy_version: null, protection_reason: null, fda_reported_verified_at: null, fda_valid_until: null, connectivity: "online",
  created_at: "2026-11-27T23:40:00.000000Z", liveness: "live", receipt_age_seconds: 30, recent_alerts: [],
};

afterEach(() => vi.unstubAllGlobals());
const serve = (body: unknown) => vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(body), { status: 200 })));

describe("DeviceDetail", () => {
  it("shows iOS findings with plain titles, severity text and remediation", async () => {
    serve({
      ...base, platform: "ios", fda_state: "not_applicable", protection_status: "degraded", current_protection: "degraded",
      last_reported_protection: "degraded", reason: "network.tls_interception,device.no_passcode",
      posture: { risk_level: "critical", findings: 2, "device.no_passcode": "high", "network.tls_interception": "critical" },
      coverage: { coverage: { "web.safari": "on", "sms.filter": "user_configured", "network.wifi": "off" }, counters: {} },
    });
    render(<DeviceDetail id={ID} isAdmin={false} />);
    expect(await screen.findByText("Encrypted traffic is being intercepted")).toBeInTheDocument();
    expect(screen.getByText("No passcode set")).toBeInTheDocument();
    const titles = screen.getAllByTestId("finding-title").map((e) => e.textContent);
    expect(titles[0]).toBe("Encrypted traffic is being intercepted");  // most severe first
    expect(screen.getAllByText(/Turn Passcode On/).length).toBeGreaterThan(0);
    expect(screen.getByText("Critical risk")).toBeInTheDocument();
    expect(screen.getByText("Safari web protection")).toBeInTheDocument();
    expect(screen.queryByText(/Full Disk Access/)).toBeNull();  // never FDA wording for iOS
  });

  it("shows macOS Full Disk Access evidence and sensor counters", async () => {
    serve({
      ...base, platform: "macos", fda_state: "granted", protection_status: "protected", current_protection: "protected",
      last_reported_protection: "protected", reason: null, fda_reported_verified_at: "2026-11-28T00:00:00.000000Z",
      fda_valid_until: "2026-11-28T00:05:00.000000Z", posture: null,
      coverage: { coverage: { "process.exec": "active", "security.tcc": "active" }, counters: { events_lost: 3, outbox_depth: 1 } },
    });
    render(<DeviceDetail id={ID} isAdmin={true} />);
    expect(await screen.findByText("Full Disk Access")).toBeInTheDocument();
    expect(screen.getByText("granted")).toBeInTheDocument();
    expect(screen.getByText("events_lost")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "More" }));
    expect(screen.getByRole("menuitem", { name: "Revoke device…" })).toBeInTheDocument();
  });

  it("renders untrusted posture keys as text and ignores unknown findings safely", async () => {
    serve({
      ...base, platform: "ios", fda_state: "not_applicable", protection_status: "protected", current_protection: "protected",
      last_reported_protection: "protected", reason: null,
      posture: { risk_level: "low", findings: 1, "device.<img src=x onerror=alert(1)>": "low" }, coverage: null,
    });
    const { container } = render(<DeviceDetail id={ID} isAdmin={false} />);
    await screen.findByText("Low risk");
    expect(container.querySelector("img")).toBeNull();
  });
});

describe("macOS posture", () => {
  it("lists posture weaknesses with fixes and shows the raw facts", async () => {
    serve({
      ...base, platform: "macos", fda_state: "unknown", protection_status: "unprotected", current_protection: "unprotected",
      last_reported_protection: "unprotected", reason: "no_health_evidence", coverage: null, group: null,
      posture: { risk_level: "critical", findings: 2, "mac.sip_disabled": "critical", "mac.firewall_off": "medium",
                 "posture.sip": "off", "posture.filevault": "on", "posture.firewall": "off", "posture.os_version": "27.2.1", "posture.admin_users": 1 },
    });
    render(<DeviceDetail id={ID} isAdmin={false} />);
    expect(await screen.findByText("System Integrity Protection is off")).toBeInTheDocument();
    const titles = screen.getAllByTestId("posture-title").map((e) => e.textContent);
    expect(titles).toEqual(["System Integrity Protection is off", "Firewall is off"]);
    expect(screen.getByText(/csrutil enable/)).toBeInTheDocument();
    expect(screen.getByText("FileVault")).toBeInTheDocument();
    expect(screen.getByText("27.2.1")).toBeInTheDocument();
  });
});
