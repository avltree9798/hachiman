import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { PoliciesPage } from "../src/pages/Policies";

const G1 = "6f1c102b-0000-4000-8000-0000000000b1";
type Call = { method: string; url: string; body: unknown };
const RULES = [
  { id: "DEV-002", title: "Newly observed executable from a dependency", description: "d", severity: "low", confidence: "low", platforms: ["macos"], attack: [] },
  { id: "EXEC-003", title: "Known-bad executable", description: "d", severity: "high", confidence: "high", platforms: ["macos"], attack: [] },
  { id: "MOB-001", title: "iOS only", description: "d", severity: "high", confidence: "high", platforms: ["ios"], attack: [] },
];
const DEFAULTS = { disabled_rules: [], severity_overrides: {}, allow_live_shell: false, blocked_domains: [], blocked_ips: [] };

function server(routes: Record<string, (body: unknown) => [number, unknown] | unknown>) {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit) => {
    const method = init.method ?? "GET";
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method, url, body });
    const h = routes[`${method} ${url}`];
    if (!h) return new Response(JSON.stringify({ error: { code: "not_found", message: "nope" } }), { status: 404 });
    const out = h(body);
    const [status, payload] = Array.isArray(out) && typeof out[0] === "number" ? out as [number, unknown] : [200, out];
    return new Response(JSON.stringify(payload), { status });
  }));
  return calls;
}
const base = (over: Record<string, (b: unknown) => unknown> = {}) => ({
  "GET /api/v1/rules": () => ({ items: RULES }),
  "GET /api/v1/group-policies": () => ({ items: [{ scope: "default", name: "All devices (default)", settings: DEFAULTS, version: 2, updated_at: null }], groups: [{ id: G1, name: "Finance" }] }),
  "GET /api/v1/policies": () => [503, { error: { code: "policy_channel_not_configured", message: "x" } }],
  ...over,
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("Policies", () => {
  it("edits the default policy and saves with the loaded version", async () => {
    const calls = server(base({ "PUT /api/v1/group-policies/default": (b) => ({ scope: "default", settings: (b as { settings: unknown }).settings, version: 3, updated_at: "x" }) }));
    render(<PoliciesPage isAdmin={true} />);
    const row = (await screen.findByText("Newly observed executable from a dependency")).closest("tr")!;
    fireEvent.click(within(row).getByRole("checkbox", { name: "DEV-002 enabled" }));
    const sevRow = screen.getByText("Known-bad executable").closest("tr")!;
    fireEvent.change(within(sevRow).getByLabelText("EXEC-003 severity"), { target: { value: "critical" } });
    fireEvent.click(screen.getByRole("checkbox", { name: /Allow live shell/ }));
    fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true));
    expect(calls.find((c) => c.method === "PUT")!.body).toEqual({
      settings: { disabled_rules: ["DEV-002"], severity_overrides: { "EXEC-003": "critical" }, allow_live_shell: true, blocked_domains: [], blocked_ips: [], auto_response: {} }, expected_version: 2,
    });
    expect(await screen.findByText(/Saved version 3/)).toBeInTheDocument();
  });

  it("only lists macOS rules", async () => {
    server(base());
    render(<PoliciesPage isAdmin={true} />);
    await screen.findByText("Known-bad executable");
    expect(screen.queryByText("iOS only")).toBeNull();
  });

  it("shows a clear conflict when someone else saved first", async () => {
    server(base({ "PUT /api/v1/group-policies/default": () => [409, { error: { code: "version_conflict", message: "the policy changed since you loaded it" } }] }));
    render(<PoliciesPage isAdmin={true} />);
    await screen.findByText("Known-bad executable");
    expect(screen.getByRole("button", { name: "Save policy" })).toBeDisabled();  // nothing to save yet
    fireEvent.click(screen.getByRole("checkbox", { name: "EXEC-003 enabled" }));
    fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
    expect(await screen.findByText(/changed since you loaded it/)).toBeInTheDocument();
  });

  it("can start a policy for a group", async () => {
    server(base());
    render(<PoliciesPage isAdmin={true} />);
    fireEvent.change(await screen.findByLabelText("Add a policy for"), { target: { value: G1 } });
    expect(await screen.findByRole("heading", { name: "Finance" })).toBeInTheDocument();
    expect(screen.getByText(/replaces the default/)).toBeInTheDocument();
  });

  it("is read-only for non-admins and explains unconfigured content updates", async () => {
    server(base());
    render(<PoliciesPage isAdmin={false} />);
    const row = (await screen.findByText("Known-bad executable")).closest("tr")!;
    expect(within(row).getByRole("checkbox", { name: "EXEC-003 enabled" })).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Save policy" })).toBeNull();
    expect(await screen.findByText(/aren't set up/)).toBeInTheDocument();
  });
});


describe("Policy blocklists", () => {
  it("edits blocked domains and IPs one per line", async () => {
    const calls = server(base({ "PUT /api/v1/group-policies/default": (b) => ({ scope: "default", settings: (b as { settings: unknown }).settings, version: 3, updated_at: "x" }) }));
    render(<PoliciesPage isAdmin={true} />);
    fireEvent.change(await screen.findByLabelText("Blocked domains"), { target: { value: "c2.example\n\n  Evil.Test \n" } });
    fireEvent.change(screen.getByLabelText("Blocked IP addresses"), { target: { value: "203.0.113.9" } });
    fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true));
    const body = calls.find((c) => c.method === "PUT")!.body as { settings: { blocked_domains: string[]; blocked_ips: string[] } };
    expect(body.settings.blocked_domains).toEqual(["c2.example", "evil.test"]);
    expect(body.settings.blocked_ips).toEqual(["203.0.113.9"]);
  });
});
