import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AddException } from "../src/components/AddException";
import { exceptionSuggestions } from "../src/lib/exceptions";
import { Settings } from "../src/pages/Settings";

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });
const SHA = "ab".repeat(32);

function server(routes: Record<string, (body: unknown) => unknown>) {
  const calls: { method: string; url: string; body: unknown }[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit) => {
    const method = init.method ?? "GET";
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ method, url, body });
    const h = routes[`${method} ${url}`];
    return new Response(JSON.stringify(h ? h(body) : { error: { code: "not_found", message: "nope" } }), { status: h ? 200 : 404 });
  }));
  return calls;
}

describe("exception suggestions", () => {
  it("offers hash, signing ID, team and the enclosing app bundle", () => {
    const s = exceptionSuggestions({ process: { signing_id: "com.vendor.tool", team_id: "ABCDE12345", executable_path: "/Applications/Tool.app/Contents/MacOS/tool" } }, SHA);
    expect(s.map((x) => [x.match_type, x.value])).toEqual([
      ["sha256", SHA], ["signing_id", "com.vendor.tool"], ["team_id", "ABCDE12345"], ["path_prefix", "/Applications/Tool.app"],
    ]);
    expect(exceptionSuggestions({ target: { path: "/tmp" } })).toEqual([]);  // too broad: never offered
  });
});

describe("Settings", () => {
  it("adds a webhook channel and shows its signing secret once", async () => {
    let items: unknown[] = [];
    const calls = server({
      "GET /api/v1/notification-channels": () => ({ items }),
      "GET /api/v1/alert-exceptions": () => ({ items: [] }),
      "POST /api/v1/notification-channels": (b) => {
        const c = { id: "6f1c102b-0000-4000-8000-0000000000d1", ...(b as object), url: "https://siem.example.com/…/hec", enabled: true,
          include_evidence: false, has_auth_header: true, created_at: "x", last_sent_at: null, last_status: null };
        items = [c];
        return { ...c, signing_secret: "s3cr3t" };
      },
    });
    render(<Settings />);
    fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "SIEM" } });
    fireEvent.change(screen.getByLabelText("Type"), { target: { value: "webhook" } });
    fireEvent.change(screen.getByLabelText("URL"), { target: { value: "https://siem.example.com/hec" } });
    fireEvent.change(screen.getByLabelText(/Authorization header/), { target: { value: "Splunk tok" } });
    fireEvent.click(screen.getByRole("button", { name: "Add channel" }));
    expect(await screen.findByText("s3cr3t")).toBeInTheDocument();
    expect(calls.find((c) => c.method === "POST")!.body).toEqual({ name: "SIEM", kind: "webhook", url: "https://siem.example.com/hec", min_severity: "high",
      auth_header: "Splunk tok", include_evidence: false });
    expect(await screen.findByText(/https:\/\/siem.example.com\/…\/hec/)).toBeInTheDocument();
  });
});

describe("AddException", () => {
  it("creates an exception from the chosen evidence value", async () => {
    const calls = server({ "POST /api/v1/alert-exceptions": (b) => ({ id: "x", ...(b as object) }) });
    const done = vi.fn();
    render(<AddException ruleId="PERS-001" evidence={{ process: { signing_id: "com.vendor.tool" } }} targetSha256={SHA} onDone={done} />);
    fireEvent.click(screen.getByLabelText("Anything signed as com.vendor.tool"));
    fireEvent.change(screen.getByLabelText(/Why is this safe/), { target: { value: "vendor updater" } });
    fireEvent.click(screen.getByRole("button", { name: "Add exception" }));
    await vi.waitFor(() => expect(done).toHaveBeenCalled());
    expect(calls[0]!.body).toEqual({ rule_id: "PERS-001", match_type: "signing_id", value: "com.vendor.tool", reason: "vendor updater" });
  });
});
