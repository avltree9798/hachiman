import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DeviceVulnerabilitiesCard } from "../src/components/Vulnerabilities";
import { Vulnerabilities } from "../src/pages/Vulnerabilities";

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
const DEV = "6f1c102b-0000-4000-8000-0000000000e1";
const cve = { id: "CVE-2023-7024", name: "Google Chromium WebRTC Heap Buffer Overflow", added: "2023-12-21", due: "2024-01-11" };

describe("vulnerabilities", () => {
  it("shows affected and clean products on a Mac", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ inventory_at: "2026-11-28T10:00:00Z", exposed: 1, items: [
      { product: "macOS", bundle_id: null, version: "26.1", cpe: "c1", checked_at: "x", cves: [], error: null },
      { product: "Google Chrome", bundle_id: "com.google.Chrome", version: "120.0.6099.109", cpe: "c2", checked_at: "x", cves: [cve], error: null },
      { product: "Zoom", bundle_id: "us.zoom.xos", version: "6.2", cpe: "c3", checked_at: null, cves: null, error: null },
    ] }))));
    render(<DeviceVulnerabilitiesCard deviceId={DEV} />);
    expect(await screen.findByText("1 affected")).toBeInTheDocument();
    expect(screen.getByText("1 exploited CVE: update")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "CVE-2023-7024" })).toHaveAttribute("href", "https://nvd.nist.gov/vuln/detail/CVE-2023-7024");
    expect(screen.getByText("Not checked yet")).toBeInTheDocument();
  });

  it("lists exposed versions across the fleet", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ items: [
      { product: "Google Chrome", version: "120.0.6099.109", cpe: "c2", device_count: 3, device_ids: [DEV], cves: [cve] },
    ] }))));
    render(<Vulnerabilities />);
    expect(await screen.findByText("3 Macs")).toBeInTheDocument();
  });
});
