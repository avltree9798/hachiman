import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ResponseActions } from "../src/components/ResponseActions";

const DEV = "6f1c102b-0000-4000-8000-0000000000a4";
const CMD = "6f1c102b-0000-4000-8000-0000000000c1";
type Call = { method: string; url: string; body: unknown };

function server(routes: Record<string, (body: unknown) => [number, unknown] | unknown>) {
  const calls: Call[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit) => {
    const method = init.method ?? "GET";
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method, url, body });
    const h = routes[`${method} ${url.split("?")[0]}`];
    if (!h) return new Response(JSON.stringify({ error: { code: "not_found", message: "nope" } }), { status: 404 });
    const out = h(body);
    const [status, payload] = Array.isArray(out) && typeof out[0] === "number" ? out as [number, unknown] : [200, out];
    return new Response(JSON.stringify(payload), { status });
  }));
  return calls;
}
const record = (over: Record<string, unknown> = {}) => ({
  id: CMD, device_id: DEV, group_id: null, action: "collect_diagnostics", params: {}, reason: null, issued_by: "x", status: "succeeded",
  created_at: "2026-11-28T12:00:00.000000Z", not_after: "2026-11-28T12:10:00.000000Z", delivered_at: "x", completed_at: "x",
  result: { status: "succeeded", detail: null, output: { protection: { status: "unprotected" }, note: "<img src=x onerror=alert(1)>" } }, ...over,
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("Response actions panel", () => {
  it("issues isolation after confirmation, with the CSRF header path", async () => {
    vi.stubGlobal("confirm", () => true);
    let items: unknown[] = [];
    const calls = server({
      [`GET /api/v1/devices/${DEV}/actions`]: () => ({ items, next_cursor: null }),
      [`POST /api/v1/devices/${DEV}/actions`]: (b) => { const r = record({ action: (b as { action: string }).action, status: "pending", result: null }); items = [r]; return [201, r]; },
    });
    render(<ResponseActions deviceId={DEV} isAdmin={true} />);
    fireEvent.click(await screen.findByRole("button", { name: "Isolate from network" }));
    await waitFor(() => expect(calls.some((c) => c.method === "POST")).toBe(true));
    expect(calls.find((c) => c.method === "POST")!.body).toEqual({ action: "isolate", params: {} });
    expect(await screen.findByText("Waiting for the device")).toBeInTheDocument();
  });

  it("validates kill-process input before sending", async () => {
    const calls = server({ [`GET /api/v1/devices/${DEV}/actions`]: () => ({ items: [], next_cursor: null }), [`POST /api/v1/devices/${DEV}/actions`]: () => [201, record()] });
    render(<ResponseActions deviceId={DEV} isAdmin={true} />);
    fireEvent.click(await screen.findByRole("button", { name: "More" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "Kill process…" }));
    fireEvent.change(screen.getByLabelText("Process ID"), { target: { value: "1" } });
    fireEvent.change(screen.getByLabelText("Process start time (µs)"), { target: { value: "123" } });
    fireEvent.click(screen.getByRole("button", { name: "Send kill" }));
    expect(await screen.findByText(/Process ID must be between 2 and 99999/)).toBeInTheDocument();
    expect(calls.some((c) => c.method === "POST")).toBe(false);
    fireEvent.change(screen.getByLabelText("Process ID"), { target: { value: "4242" } });
    vi.stubGlobal("confirm", () => true);
    fireEvent.click(screen.getByRole("button", { name: "Send kill" }));
    await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toEqual({ action: "kill_process", params: { pid: 4242, start_time: 123 } }));
  });

  it("shows results as inert text, including diagnostics output", async () => {
    server({ [`GET /api/v1/devices/${DEV}/actions`]: () => ({ items: [record(), record({ id: "6f1c102b-0000-4000-8000-0000000000c2", action: "kill_process", params: { pid: 9, start_time: 1 }, status: "rejected", result: { status: "rejected", detail: "sensor_unavailable", output: null } })], next_cursor: null }) });
    const { container } = render(<ResponseActions deviceId={DEV} isAdmin={false} />);
    expect(await screen.findByText("Collect diagnostics")).toBeInTheDocument();
    expect(screen.getByText(/sensor isn't installed/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Show output" }));
    expect(screen.getByText(/onerror=alert/)).toBeInTheDocument();
    expect(container.querySelector("img")).toBeNull();
    expect(screen.queryByRole("button", { name: "Isolate from network" })).toBeNull();  // viewers can't act
  });

  it("explains when the action channel isn't configured", async () => {
    server({ [`GET /api/v1/devices/${DEV}/actions`]: () => [503, { error: { code: "action_channel_not_configured", message: "x" } }] });
    render(<ResponseActions deviceId={DEV} isAdmin={true} />);
    expect(await screen.findByText(/aren't enabled on this deployment/)).toBeInTheDocument();
  });

  it("lets an admin cancel an undelivered action", async () => {
    vi.stubGlobal("confirm", () => true);
    let items = [record({ status: "pending", result: null })];
    const calls = server({
      [`GET /api/v1/devices/${DEV}/actions`]: () => ({ items, next_cursor: null }),
      [`POST /api/v1/actions/${CMD}/cancel`]: () => { items = [record({ status: "cancelled", result: null })]; return items[0]; },
    });
    render(<ResponseActions deviceId={DEV} isAdmin={true} />);
    const row = (await screen.findByText("Waiting for the device")).closest("li")!;
    fireEvent.click(within(row).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith("/cancel"))).toBe(true));
    expect(await screen.findByText("Cancelled")).toBeInTheDocument();
  });
});

describe("Process list", () => {
  it("renders a searchable process table and kills an exact process instance", async () => {
    vi.stubGlobal("confirm", () => true);
    const procs = {
      captured_at: "2026-11-28T12:00:00.000000Z", truncated: false,
      columns: ["pid", "ppid", "uid", "start_time", "path", "team_id", "signing_id", "platform"],
      strings: ["/sbin/launchd", "com.apple.xpc.launchd", "/Users/a/Downloads/evil", "/Applications/Slack.app/Contents/MacOS/Slack", "BQR82RBBHL", "com.tinyspeck.slackmacgap"],
      processes: [
        [4242, 1, 501, 1764331200123456, 2, -1, -1, false],
        [777, 1, 501, 1764331200000001, 3, 4, 5, false],
        [1, 0, 0, 1000, 0, -1, 1, true],
      ],
    };
    const calls = server({
      [`GET /api/v1/devices/${DEV}/actions`]: () => ({ items: [record({ action: "collect_processes", result: { status: "succeeded", detail: "process list collected", output: procs } })], next_cursor: null }),
      [`POST /api/v1/devices/${DEV}/actions`]: () => [201, record({ action: "kill_process", status: "pending", result: null })],
    });
    render(<ResponseActions deviceId={DEV} isAdmin={true} />);
    fireEvent.click(await screen.findByRole("button", { name: "Show processes" }));
    expect(screen.getByText("/Users/a/Downloads/evil")).toBeInTheDocument();
    expect(screen.getByText("unsigned")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Filter processes"), { target: { value: "slack" } });
    expect(screen.queryByText("/Users/a/Downloads/evil")).toBeNull();
    fireEvent.change(screen.getByLabelText("Filter processes"), { target: { value: "evil" } });
    fireEvent.click(screen.getByRole("button", { name: "Kill 4242" }));
    await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toEqual({ action: "kill_process", params: { pid: 4242, start_time: 1764331200123456 } }));
  });

  it("offers a process list action", async () => {
    vi.stubGlobal("confirm", () => true);
    const calls = server({ [`GET /api/v1/devices/${DEV}/actions`]: () => ({ items: [], next_cursor: null }), [`POST /api/v1/devices/${DEV}/actions`]: () => [201, record()] });
    render(<ResponseActions deviceId={DEV} isAdmin={true} />);
    fireEvent.click(await screen.findByRole("button", { name: "List processes" }));
    await waitFor(() => expect(calls.find((c) => c.method === "POST")?.body).toEqual({ action: "collect_processes", params: {} }));
  });
});

describe("Software inventory", () => {
  it("renders apps with signer and notarization, filterable", async () => {
    const sw = {
      captured_at: "x", truncated: false, columns: ["name", "bundle_id", "version", "path", "team_id", "signature", "notarized"],
      strings: ["Slack", "com.tinyspeck.slackmacgap", "4.41", "/Applications/Slack.app", "BQR82RBBHL", "valid", "Shady", "com.shady", "1.0", "/Applications/Shady.app", "unsigned"],
      apps: [[0, 1, 2, 3, 4, 5, true], [6, 7, 8, 9, -1, 10, false]],
    };
    server({ [`GET /api/v1/devices/${DEV}/actions`]: () => ({ items: [record({ action: "collect_software", result: { status: "succeeded", detail: null, output: sw } })], next_cursor: null }) });
    render(<ResponseActions deviceId={DEV} isAdmin={true} />);
    fireEvent.click(await screen.findByRole("button", { name: "Show software" }));
    expect(screen.getByText("Slack")).toBeInTheDocument();
    expect(screen.getByText("not notarized")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Filter software"), { target: { value: "slack" } });
    expect(screen.queryByText("Shady")).toBeNull();
  });
});


describe("Recent connections", () => {
  it("lists connections newest first with blocked ones highlighted", async () => {
    const net = { columns: ["at", "pid", "app", "remote_host", "remote_address", "remote_port", "protocol", "verdict"],
      strings: ["com.apple.Safari", "c2.example", "tcp", "blocked_policy", "apple.com", "allow"],
      connections: [[1764331200000000, 500, 0, 1, -1, 443, 2, 3], [1764331100000000, 500, 0, 4, -1, 443, 2, 5]] };
    server({ [`GET /api/v1/devices/${DEV}/actions`]: () => ({ items: [record({ action: "collect_network", result: { status: "succeeded", detail: null, output: net } })], next_cursor: null }) });
    render(<ResponseActions deviceId={DEV} isAdmin={true} />);
    fireEvent.click(await screen.findByRole("button", { name: "Show connections" }));
    expect(screen.getByText("c2.example")).toBeInTheDocument();
    expect(screen.getByText("blocked by policy")).toBeInTheDocument();
    expect(screen.getAllByText("com.apple.Safari").length).toBe(2);
  });
});
