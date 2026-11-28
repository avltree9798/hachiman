import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DeviceDetail } from "../src/pages/DeviceDetail";
import { Groups } from "../src/pages/Groups";

const G1 = "6f1c102b-0000-4000-8000-0000000000b1";
const DEV = "6f1c102b-0000-4000-8000-0000000000a4";
type Call = { method: string; url: string; body: unknown; headers: Record<string, string> };

function server(routes: Record<string, (body: unknown) => unknown>) {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit) => {
    const method = init.method ?? "GET";
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method, url, body, headers: init.headers as Record<string, string> });
    const handler = routes[`${method} ${url}`];
    if (!handler) return new Response(JSON.stringify({ error: { code: "not_found", message: "nope" } }), { status: 404 });
    return new Response(JSON.stringify(handler(body)), { status: 200 });
  }));
  return calls;
}
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("Groups page", () => {
  it("lists groups with device counts and lets an admin create one", async () => {
    let groups = [{ id: G1, name: "Finance", description: "Finance laptops", device_count: 3, created_at: "x", updated_at: "x" }];
    const calls = server({
      "GET /api/v1/groups": () => ({ items: groups }),
      "POST /api/v1/groups": (b) => { const g = { id: "6f1c102b-0000-4000-8000-0000000000b2", ...(b as object), device_count: 0 }; groups = [...groups, g as never]; return g; },
    });
    render(<Groups isAdmin={true} />);
    const row = (await screen.findByText("Finance")).closest("tr")!;
    expect(within(row).getByText("3")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Group name"), { target: { value: "Engineering" } });
    fireEvent.click(screen.getByRole("button", { name: "Create group" }));
    expect(await screen.findByText("Engineering")).toBeInTheDocument();
    const post = calls.find((c) => c.method === "POST")!;
    expect(post.body).toEqual({ name: "Engineering" });
    expect(post.headers["x-hachiman-csrf"]).toBe("1");
  });

  it("hides changes from non-admins", async () => {
    server({ "GET /api/v1/groups": () => ({ items: [{ id: G1, name: "Finance", description: null, device_count: 0, created_at: "x", updated_at: "x" }] }) });
    render(<Groups isAdmin={false} />);
    await screen.findByText("Finance");
    expect(screen.queryByRole("button", { name: "Create group" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Delete/ })).toBeNull();
  });

  it("deletes after confirmation", async () => {
    vi.stubGlobal("confirm", () => true);
    let items = [{ id: G1, name: "Finance", description: null, device_count: 2, created_at: "x", updated_at: "x" }];
    const calls = server({ "GET /api/v1/groups": () => ({ items }), [`DELETE /api/v1/groups/${G1}`]: () => { items = []; return { deleted: true }; } });
    render(<Groups isAdmin={true} />);
    fireEvent.click(await screen.findByRole("button", { name: "Delete Finance" }));
    await waitFor(() => expect(screen.queryByText("Finance")).toBeNull());
    expect(calls.some((c) => c.method === "DELETE")).toBe(true);
  });
});

describe("Device group assignment", () => {
  it("shows the group and lets an admin move the device", async () => {
    const device = {
      id: DEV, label: null, platform: "macos", os_version: "26.1", agent_version: "1.0.0", status: "active", last_seen_at: new Date().toISOString(),
      policy_version: null, protection_status: "unprotected", protection_reason: "no_health_evidence", fda_state: "unknown",
      fda_reported_verified_at: null, fda_valid_until: null, connectivity: "online", created_at: "x", liveness: "live",
      receipt_age_seconds: 1, current_protection: "unprotected", last_reported_protection: "unprotected", reason: "no_health_evidence",
      coverage: null, posture: null, recent_alerts: [], group: null,
    };
    const calls = server({
      [`GET /api/v1/devices/${DEV}`]: () => device,
      "GET /api/v1/groups": () => ({ items: [{ id: G1, name: "Finance", description: null, device_count: 0, created_at: "x", updated_at: "x" }] }),
      [`PUT /api/v1/devices/${DEV}/group`]: (b) => { device.group = (b as { group_id: string }).group_id ? { id: G1, name: "Finance" } as never : null; return {}; },
    });
    render(<DeviceDetail id={DEV} isAdmin={true} />);
    const select = await screen.findByLabelText("Group");
    await waitFor(() => expect(within(select).getByText("Finance")).toBeInTheDocument());
    fireEvent.change(select, { target: { value: G1 } });
    await waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true));
    expect(calls.find((c) => c.method === "PUT")!.body).toEqual({ group_id: G1 });
  });
});
