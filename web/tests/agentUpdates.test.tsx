import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AgentUpdates } from "../src/components/AgentUpdates";

const URL_ = "https://github.com/avltree9798/hachiman/releases/download/agent-v1.1.0/hachiman-agent-1.1.0.tar.gz";
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("Mac agent updates", () => {
  it("registers a release, rolls it out and turns on automatic updates", async () => {
    const calls: { method: string; url: string; body: unknown }[] = [];
    let releases: unknown[] = [];
    let auto = false;
    vi.stubGlobal("confirm", () => true);
    vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit) => {
      const method = init.method ?? "GET";
      const body = init.body ? JSON.parse(String(init.body)) : undefined;
      calls.push({ method, url, body });
      const json = (x: unknown) => new Response(JSON.stringify(x));
      if (method === "POST" && url.endsWith("/agent-releases")) { releases = [{ ...body, created_at: "2026-11-28T12:00:00Z" }]; return json(releases[0]); }
      if (url.endsWith("/deploy")) return json({ issued: 3, up_to_date: 1, over_limit: false });
      if (method === "PUT") { auto = body.auto_update; return json(body); }
      return json({ releases, auto_update: auto, target_version: auto ? "1.1.0" : null, fleet_versions: { "1.0.0": 3, "1.1.0": 1 } });
    }));
    render(<AgentUpdates />);
    expect(await screen.findByText("Macs now: 3 on 1.0.0, 1 on 1.1.0.")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Version"), { target: { value: "1.1.0" } });
    fireEvent.change(screen.getByLabelText("Release URL"), { target: { value: URL_ } });
    fireEvent.change(screen.getByLabelText("SHA-256"), { target: { value: "ab".repeat(32) } });
    fireEvent.change(screen.getByLabelText("Size (bytes)"), { target: { value: "12345" } });
    fireEvent.click(screen.getByRole("button", { name: "Register release" }));
    expect(await screen.findByText(/Version 1.1.0 registered/)).toBeInTheDocument();
    expect(calls.find((c) => c.method === "POST")!.body).toEqual({ version: "1.1.0", url: URL_, sha256: "ab".repeat(32), size: 12345 });
    fireEvent.click(await screen.findByRole("button", { name: "Update Macs now" }));
    expect(await screen.findByText(/sent to 3 Macs; 1 already up to date/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("checkbox"));
    await waitFor(() => expect(calls.find((c) => c.method === "PUT")!.body).toEqual({ auto_update: true, target_version: "1.1.0" }));
    expect(await screen.findByText("Automatic")).toBeInTheDocument();
  });

  it("refuses a half-pasted release before sending anything", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ releases: [], auto_update: false, target_version: null, fleet_versions: {} }))));
    render(<AgentUpdates />);
    fireEvent.change(await screen.findByLabelText("Version"), { target: { value: "1.1" } });
    fireEvent.click(screen.getByRole("button", { name: "Register release" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/exactly as release-macos-agent.sh printed/);
  });
});
