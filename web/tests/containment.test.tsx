import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AlertDetail } from "../src/pages/AlertDetail";
import { PoliciesPage } from "../src/pages/Policies";

const AID = "6f1c102b-0000-4000-8000-0000000000e1";
const DEV = "6f1c102b-0000-4000-8000-0000000000a4";
const SHA = "ab".repeat(32);
type Call = { method: string; url: string; body: unknown };
function server(routes: Record<string, (b: unknown) => unknown>) {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit) => {
    const method = init.method ?? "GET";
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method, url, body });
    const h = routes[`${method} ${url}`];
    return new Response(JSON.stringify(h ? h(body) : { error: { code: "not_found", message: "x" } }), { status: h ? 200 : 404 });
  }));
  return calls;
}
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
const alert = (over = {}) => ({
  id: AID, device_id: DEV, platform: "macos", rule_id: "PERS-001", rule_version: 1, reported_severity: "high", confidence: "high",
  first_seen_at: "x", last_seen_at: "x", count: 1, status: "open", version: 1, summary: "Unsigned launch agent", cloud_created_at: "x",
  evidence: {}, evidence_scope: "x", notes: [], target_sha256: SHA, ...over,
});

describe("Containment from an alert", () => {
  it("lets an admin contain the alert's executable by hash", async () => {
    vi.stubGlobal("confirm", () => true);
    const calls = server({ [`GET /api/v1/alerts/${AID}`]: () => alert(), [`POST /api/v1/devices/${DEV}/actions`]: () => ({ id: "x" }) });
    render(<AlertDetail id={AID} canWrite={true} isAdmin={true} />);
    expect(await screen.findByText(SHA.slice(0, 16) + "…")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Contain executable" }));
    await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toEqual({ action: "contain_executable", params: { sha256: SHA, quarantine: true } }));
    expect(await screen.findByText(/Containment sent/)).toBeInTheDocument();
  });

  it("is not offered without a hash, on iPhones, or to non-admins", async () => {
    for (const [a, admin] of [[alert({ target_sha256: null }), true], [alert({ platform: "ios" }), true], [alert(), false]] as const) {
      server({ [`GET /api/v1/alerts/${AID}`]: () => a });
      render(<AlertDetail id={AID} canWrite={true} isAdmin={admin} />);
      await screen.findByText("Unsigned launch agent");
      expect(screen.queryByRole("button", { name: "Contain executable" })).toBeNull();
      cleanup();
    }
  });
});

describe("Automatic response in policy", () => {
  it("sets a per-rule automatic response", async () => {
    const calls = server({
      "GET /api/v1/rules": () => ({ items: [{ id: "PERS-001", title: "Unsigned persistence", description: "d", severity: "high", confidence: "high", platforms: ["macos"], attack: [] }] }),
      "GET /api/v1/group-policies": () => ({ items: [{ scope: "default", name: "All devices (default)", settings: { disabled_rules: [], severity_overrides: {}, allow_live_shell: false, blocked_domains: [], blocked_ips: [], auto_response: {} }, version: 1, updated_at: null }], groups: [] }),
      "GET /api/v1/policies": () => ({ scope: "x", items: [] }),
      "PUT /api/v1/group-policies/default": (b) => ({ scope: "default", settings: (b as { settings: unknown }).settings, version: 2, updated_at: "x" }),
    });
    render(<PoliciesPage isAdmin={true} />);
    const row = (await screen.findByText("Unsigned persistence")).closest("tr")!;
    fireEvent.change(within(row).getByLabelText("PERS-001 automatic response"), { target: { value: "contain_and_quarantine" } });
    fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect((calls.find((c) => c.method === "PUT")?.body as { settings: { auto_response: unknown } })?.settings.auto_response)
      .toEqual({ "PERS-001": "contain_and_quarantine" }));
  });
});
