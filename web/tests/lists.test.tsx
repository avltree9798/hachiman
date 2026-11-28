import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CHUNK_BYTES, checkAdList, chunks } from "../src/lib/adlist";
import { Lists } from "../src/pages/Lists";

const LIST_ID = "6f1c102b-0000-4000-8000-0000000000c1";
const ok = (n: number) => JSON.stringify(Array.from({ length: n }, (_, i) => ({ trigger: { "url-filter": `ads${i}\\.example` }, action: { type: "block" } })));

describe("ad list check (mirrors the phone)", () => {
  it("accepts a normal list and refuses ones that break browsing", () => {
    expect(checkAdList(ok(3), 10)).toEqual({ ok: true, rules: 3 });
    const everything = JSON.stringify([{ trigger: { "url-filter": ".*[::].*" }, action: { type: "block" } }]);
    const r = checkAdList(everything, 10);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.examples[0]).toContain("blocks https://www.apple.com/");
    expect(checkAdList(JSON.stringify([{ trigger: { "url-filter": ".*" }, action: { type: "css-display-none", selector: "body" } }]), 10).ok).toBe(false);
    expect(checkAdList(JSON.stringify([{ trigger: { "url-filter": ".*", "if-domain": ["*ads.example"] }, action: { type: "block" } }]), 10).ok).toBe(true);
    expect(checkAdList("{}", 2).ok).toBe(false);
    expect(checkAdList('[{"trigger":{},"action":{"type":"css-display-none","selector":"+js(x)"}}]', 10).ok).toBe(false);
  });
  it("splits into console-sized chunks", () => {
    const parts = chunks(new Uint8Array(CHUNK_BYTES * 2 + 5));
    expect(parts.map((p) => p.length)).toEqual([CHUNK_BYTES, CHUNK_BYTES, 5]);
  });
});

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("Lists page", () => {
  it("uploads, signs and shows the new version", async () => {
    const calls: { method: string; url: string; body: unknown }[] = [];
    let published = false;
    vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit) => {
      const method = init.method ?? "GET";
      const body = init.body ? JSON.parse(String(init.body)) : undefined;
      calls.push({ method, url, body });
      const json = (x: unknown, status = 200) => new Response(JSON.stringify(x), { status });
      if (url.endsWith("/agent-releases")) return json({ releases: [], available: [], auto_update: false, target_version: null, fleet_versions: {}, bucket_configured: true });
      if (method === "GET") return json({
        lists: published ? [{ id: LIST_ID, name: "adblock", version: 1, status: "published", size: 1, chunk_count: 1, rule_count: 3, created_by: "m", created_at: "2026-11-28T12:00:00Z", published_at: "2026-11-28T12:00:00Z" }] : [],
        threat: { host_count: 1234, configured: true, last_run_at: null, last_success_at: "2026-11-28T12:00:00Z", last_error: null },
      });
      if (method === "POST" && url.endsWith("/content-lists/adblock")) return json({ id: LIST_ID, version: 1, chunk_bytes: CHUNK_BYTES }, 201);
      if (method === "PUT") return json({ idx: 0, sha256: "x" });
      published = true;
      return json({ id: LIST_ID, version: 1, published_at: "2026-11-28T12:00:00Z" });
    }));
    render(<Lists />);
    expect(await screen.findByText("1,234 domains")).toBeInTheDocument();
    const file = new File([ok(3)], "cleaned.json", { type: "application/json" });
    fireEvent.change(screen.getByLabelText(/Safari content-blocker list/), { target: { files: [file] } });
    fireEvent.click(await screen.findByRole("button", { name: "Publish to phones" }));
    expect(await screen.findByText(/Version 1 published/)).toBeInTheDocument();
    const create = calls.find((c) => c.method === "POST" && c.url.endsWith("/content-lists/adblock"))!;
    expect(create.body).toEqual({ size: ok(3).length, chunk_count: 1, rule_count: 3 });
    const put = calls.find((c) => c.method === "PUT")!;
    expect(atob((put.body as { data: string }).data)).toBe(ok(3));
    await waitFor(() => expect(screen.getByText("Live")).toBeInTheDocument());
  });

  it("refuses a list that would block every page", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) => new Response(JSON.stringify(url.endsWith("/agent-releases")
      ? { releases: [], available: [], auto_update: false, target_version: null, fleet_versions: {}, bucket_configured: true }
      : { lists: [], threat: { host_count: 0, configured: false, last_run_at: null, last_success_at: null, last_error: null } }))));
    render(<Lists />);
    const bad = JSON.stringify([{ trigger: { "url-filter": ".*[::].*" }, action: { type: "block" } }]);
    fireEvent.change(screen.getByLabelText(/Safari content-blocker list/), { target: { files: [new File([bad], "bad.json")] } });
    expect(await screen.findByText(/would break ordinary sites/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Publish to phones" })).toBeNull();
  });
});
