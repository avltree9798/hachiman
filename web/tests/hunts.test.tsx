import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Hunts } from "../src/pages/Hunts";

const HID = "6f1c102b-0000-4000-8000-0000000000f1";
const D1 = "6f1c102b-0000-4000-8000-0000000000a1";
const D2 = "6f1c102b-0000-4000-8000-0000000000a2";
type Call = { method: string; url: string; body: unknown };
function server(routes: Record<string, (b: unknown) => unknown>) {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit) => {
    const method = init.method ?? "GET";
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method, url, body });
    const h = routes[`${method} ${url.split("?")[0]}`];
    return new Response(JSON.stringify(h ? h(body) : { error: { code: "not_found", message: "x" } }), { status: h ? (method === "POST" ? 201 : 200) : 404 });
  }));
  return calls;
}
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("Hunts", () => {
  it("starts a hunt and shows per-device matches", async () => {
    const calls = server({
      "GET /api/v1/hunts": () => ({ items: [], next_cursor: null }),
      "GET /api/v1/groups": () => ({ items: [] }),
      "POST /api/v1/hunts": () => ({ id: HID, type: "bundle_id", value: "com.evil.app", targeted: 2, skipped_unsupported: 1, skipped_over_limit: 0 }),
      [`GET /api/v1/hunts/${HID}`]: () => ({
        id: HID, type: "bundle_id", value: "com.evil.app", created_at: "x", targeted: 2,
        summary: { devices: 2, completed: 2, with_matches: 1 },
        devices: [
          { device_id: D1, label: "Finance Mac", status: "succeeded", matches: [{ where: "application", path: "/Applications/Evil.app" }], detail: null },
          { device_id: D2, label: null, status: "succeeded", matches: [], detail: null },
        ],
      }),
    });
    render(<Hunts isAdmin={true} />);
    fireEvent.change(await screen.findByLabelText("Look for"), { target: { value: "bundle_id" } });
    fireEvent.change(screen.getByLabelText("Value"), { target: { value: "com.evil.app" } });
    fireEvent.click(screen.getByRole("button", { name: "Start hunt" }));
    await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toEqual({ type: "bundle_id", value: "com.evil.app" }));
    expect(await screen.findByText("/Applications/Evil.app")).toBeInTheDocument();
    expect(screen.getByText("Finance Mac")).toBeInTheDocument();
    expect(screen.getByText(/1 of 2 Macs matched/)).toBeInTheDocument();
    expect(screen.getByText(/1 iPhone skipped/)).toBeInTheDocument();
    expect(screen.getByText("Nothing found")).toBeInTheDocument();
  });

  it("validates input before sending and hides the form from non-admins", async () => {
    const calls = server({ "GET /api/v1/hunts": () => ({ items: [], next_cursor: null }), "GET /api/v1/groups": () => ({ items: [] }) });
    render(<Hunts isAdmin={true} />);
    fireEvent.change(await screen.findByLabelText("Value"), { target: { value: "not-a-hash" } });
    fireEvent.click(screen.getByRole("button", { name: "Start hunt" }));
    expect(await screen.findByText(/64 lowercase hex/)).toBeInTheDocument();
    expect(calls.some((c) => c.method === "POST")).toBe(false);
    cleanup();
    server({ "GET /api/v1/hunts": () => ({ items: [], next_cursor: null }), "GET /api/v1/groups": () => ({ items: [] }) });
    render(<Hunts isAdmin={false} />);
    await screen.findByText(/Recent hunts/);
    expect(screen.queryByRole("button", { name: "Start hunt" })).toBeNull();
  });
});
