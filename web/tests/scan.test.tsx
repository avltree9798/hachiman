import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { pushResultText } from "../src/lib/scan";
import { DeviceDetail } from "../src/pages/DeviceDetail";

const DEV = "6f1c102b-0000-4000-8000-0000000000a9";
const phone = (push: unknown) => ({
  id: DEV, label: "Anthony's iPhone", platform: "ios", os_version: "26.1", agent_version: "1.0.0", status: "active", last_seen_at: "2026-11-28T12:00:00Z",
  policy_version: null, protection_status: null, protection_reason: null, fda_state: null, fda_reported_verified_at: null, fda_valid_until: null,
  connectivity: null, created_at: "2026-11-28T10:00:00Z", group: null, integrity_state: null, integrity_reason: null,
  coverage: {}, posture: null, recent_alerts: [], push,
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("on-demand scan", () => {
  it("explains APNs outcomes", () => {
    expect(pushResultText("sent")).toMatch(/Apple accepted/);
    expect(pushResultText("failed:InvalidProviderToken")).toMatch(/APNS_AUTH_KEY/);
    expect(pushResultText("failed:Weird")).toBe("Apple refused the push (Weird).");
  });

  it("sends a scan request from an iPhone's page", async () => {
    const calls: string[] = [];
    vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit) => {
      calls.push(`${init.method ?? "GET"} ${url}`);
      if (init.method === "POST") return new Response(JSON.stringify({ result: "sent", apns_status: 200 }));
      if (url.includes("/groups")) return new Response(JSON.stringify({ items: [] }));
      return new Response(JSON.stringify(phone({ registered: true, last_sent_at: null, last_result: null })));
    }));
    render(<DeviceDetail id={DEV} isAdmin={true} />);
    fireEvent.click(await screen.findByRole("button", { name: "Scan now" }));
    expect(await screen.findByText(/Apple accepted the request/)).toBeInTheDocument();
    expect(calls).toContain(`POST /api/v1/devices/${DEV}/scan`);
  });

  it("is disabled until the phone registers for pushes", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) => new Response(JSON.stringify(url.includes("/groups") ? { items: [] }
      : phone({ registered: false, last_sent_at: null, last_result: null })))));
    render(<DeviceDetail id={DEV} isAdmin={true} />);
    expect(await screen.findByRole("button", { name: "Scan now" })).toBeDisabled();
  });
});
