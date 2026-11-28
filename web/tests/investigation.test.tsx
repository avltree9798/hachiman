import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ProcessChain, RelatedAlerts } from "../src/components/Investigation";

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
const A = "6f1c102b-0000-4000-8000-0000000000a1", B = "6f1c102b-0000-4000-8000-0000000000a2", C = "6f1c102b-0000-4000-8000-0000000000a3";
const row = (id: string, rule: string, extra = {}) => ({ id, device_id: "d1", rule_id: rule, reported_severity: "high", status: "open", summary: `${rule} alert`,
  count: 1, first_seen_at: "2026-11-28T10:00:00Z", last_seen_at: "2026-11-28T10:00:00Z", cloud_created_at: "2026-11-28T10:00:00Z", target_sha256: null, ...extra });

describe("investigation", () => {
  it("draws the process chain nearest parent first", () => {
    render(<ProcessChain evidence={{ process: { executable_path: "/bin/sh", is_platform_binary: true },
      lineage: [{ executable_path: "/Users/~/Downloads/Installer.app/Contents/MacOS/x", team_id: "ABCDE12345" }, { executable_path: "/sbin/launchd", is_platform_binary: true }] }} />);
    const items = screen.getAllByRole("listitem").map((li) => li.textContent);
    expect(items[0]).toContain("/bin/sh");
    expect(items[1]).toContain("Installer.app");
    expect(items[1]).toContain("ABCDE12345");
    expect(items[2]).toContain("/sbin/launchd");
  });

  it("renders nothing without a lineage", () => {
    const { container } = render(<ProcessChain evidence={{ process: { executable_path: "/bin/sh" } }} />);
    expect(container).toBeEmptyDOMElement();
  });

  it("shows the device timeline and other affected devices", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({
      timeline: [row(A, "PERS-001"), row(B, "NET-001")], other_devices: [row(C, "PERS-001", { device_id: "d2", device_label: "Finance Mac" })], devices_affected: 1,
    }))));
    render(<RelatedAlerts alertId={A} />);
    expect(await screen.findByText(/PERS-001 alert \(this alert\)/)).toBeInTheDocument();
    expect(screen.getByText("Seen on 1 other device")).toBeInTheDocument();
    expect(screen.getByText(/Finance Mac/)).toBeInTheDocument();
  });
});
