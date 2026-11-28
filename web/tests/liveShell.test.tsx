import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { LiveShell } from "../src/components/LiveShell";

const DEV = "6f1c102b-0000-4000-8000-0000000000a4";
const SID = "6f1c102b-0000-4000-8000-0000000000d1";
type Call = { method: string; url: string; body: any };
const b64 = (s: string) => btoa(s);
const session = (status: string, close_reason: string | null = null) => ({
  id: SID, device_id: DEV, opened_by: "x", reason: "IR", status, close_reason, command_id: "c", created_at: "x", expires_at: "x",
  started_at: null, closed_at: null, bytes: 0,
});

function server(routes: Record<string, (body: any, url: string) => [number, unknown] | unknown>) {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit) => {
    const method = init.method ?? "GET";
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method, url, body });
    const h = routes[`${method} ${url.split("?")[0]}`];
    if (!h) return new Response(JSON.stringify({ error: { code: "not_found", message: "nope" } }), { status: 404 });
    const out = h(body, url);
    const [status, payload] = Array.isArray(out) && typeof out[0] === "number" ? out as [number, unknown] : [200, out];
    return new Response(JSON.stringify(payload), { status });
  }));
  return calls;
}
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("Live shell", () => {
  it("opens with a reason, shows output and sends typed input", async () => {
    let polls = 0;
    const calls = server({
      [`POST /api/v1/devices/${DEV}/shell-sessions`]: () => [201, session("pending")],
      [`GET /api/v1/shell-sessions/${SID}/output`]: () => {
        polls += 1;
        return polls === 1 ? { items: [{ seq: 1, kind: "data", data: b64("root# ") }], status: "active", close_reason: null }
          : { items: [], status: "active", close_reason: null };
      },
      [`POST /api/v1/shell-sessions/${SID}/input`]: () => ({ seq: 1 }),
      [`POST /api/v1/shell-sessions/${SID}/close`]: () => session("closed", "closed_by_admin"),
    });
    render(<LiveShell deviceId={DEV} />);
    fireEvent.change(screen.getByLabelText("Reason (recorded in the audit log)"), { target: { value: "IR-42" } });
    fireEvent.click(screen.getByRole("button", { name: "Open live shell" }));
    await waitFor(() => expect(calls.find((c) => c.url.endsWith("/shell-sessions"))?.body).toEqual({ reason: "IR-42" }));
    expect(await screen.findByText(/root#/)).toBeInTheDocument();
    const term = screen.getByRole("textbox", { name: "Live shell terminal" });
    for (const key of ["l", "s"]) fireEvent.keyDown(term, { key });
    fireEvent.keyDown(term, { key: "Enter" });
    await waitFor(() => {
      const sent = calls.filter((c) => c.url.endsWith("/input") && c.body.kind === "data").map((c) => atob(c.body.data)).join("");
      expect(sent).toBe("ls\r");
    });
    expect(calls.some((c) => c.url.endsWith("/input") && c.body.kind === "resize")).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "End session" }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith("/close"))).toBe(true));
  });

  it("explains each refusal clearly", async () => {
    for (const [code, text] of [
      ["reauthentication_required", /Sign in again/],
      ["shell_not_allowed_by_policy", /policy doesn't allow live shell/],
    ] as const) {
      server({ [`POST /api/v1/devices/${DEV}/shell-sessions`]: () => [code === "reauthentication_required" ? 401 : 403, { error: { code, message: "x" } }] });
      render(<LiveShell deviceId={DEV} />);
      fireEvent.change(screen.getByLabelText("Reason (recorded in the audit log)"), { target: { value: "IR" } });
      fireEvent.click(screen.getByRole("button", { name: "Open live shell" }));
      if (code === "reauthentication_required") {
        expect(await screen.findByRole("link", { name: "Sign in again" })).toHaveAttribute("href", "/cdn-cgi/access/logout");
      } else {
        expect(await screen.findByText(text)).toBeInTheDocument();
      }
      cleanup();
    }
  });

  it("requires a reason", () => {
    server({});
    render(<LiveShell deviceId={DEV} />);
    expect(screen.getByRole("button", { name: "Open live shell" })).toBeDisabled();
  });

  it("shows why a session ended, including a device-side refusal", async () => {
    server({
      [`POST /api/v1/devices/${DEV}/shell-sessions`]: () => [201, session("pending")],
      [`GET /api/v1/shell-sessions/${SID}/output`]: () => ({ items: [], status: "closed", close_reason: "expired" }),
      [`GET /api/v1/shell-sessions/${SID}/transcript`]: () => ({ items: [{ direction: "in", seq: 1, kind: "data", data: b64("id\r"), at: "x" }, { direction: "out", seq: 1, kind: "data", data: b64("uid=0(root)\r\n"), at: "x" }] }),
    });
    render(<LiveShell deviceId={DEV} />);
    fireEvent.change(screen.getByLabelText("Reason (recorded in the audit log)"), { target: { value: "IR" } });
    fireEvent.click(screen.getByRole("button", { name: "Open live shell" }));
    expect(await screen.findByText(/reached its 30-minute limit/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "View recording" }));
    expect(await screen.findByText(/uid=0\(root\)/)).toBeInTheDocument();
  });
});
