import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AlertDetail } from "../src/pages/AlertDetail";

const ID = "6f1c102b-0000-4000-8000-000000000001";
const alert = {
  id: ID, rule_id: "EXEC-003", rule_version: 1, reported_severity: "high", confidence: "high", status: "open", version: 1,
  summary: "<img src=x onerror=alert(1)>", first_seen_at: "2026-11-27T10:00:00.000000Z", last_seen_at: "2026-11-27T10:05:00.000000Z",
  count: 3, platform: "macos", device_id: "d", cloud_created_at: "2026-11-27T10:00:01.000000Z",
  evidence: { note: "<script>window.pwned=1</script>" }, evidence_scope: "redacted_excerpt_full_evidence_remains_local",
  notes: [{ id: "n", author_id: "a", text: "<b>bold?</b>", created_at: "2026-11-27T11:00:00.000000Z" }],
};

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("AlertDetail", () => {
  it("renders untrusted text literally and states that full evidence stays local", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(alert), { status: 200 })));
    const { container } = render(<AlertDetail id={ID} canWrite={false} />);
    await screen.findByText("<img src=x onerror=alert(1)>");
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
    expect(screen.getByText("<b>bold?</b>")).toBeInTheDocument();
    expect(screen.getByText(/full evidence remains on the device/i)).toBeInTheDocument();
    expect((window as unknown as { pwned?: number }).pwned).toBeUndefined();
  });

  it("shows a clear message on a stale-version conflict", async () => {
    const calls: string[] = [];
    vi.stubGlobal("fetch", vi.fn(async (_u: string, init?: RequestInit) => {
      calls.push(init?.method ?? "GET");
      if (init?.method === "PATCH") return new Response(JSON.stringify({ error: { code: "conflict", message: "alert was modified; reload and retry", request_id: "r" } }), { status: 409 });
      return new Response(JSON.stringify(alert), { status: 200 });
    }));
    render(<AlertDetail id={ID} canWrite={true} />);
    await screen.findByText("<img src=x onerror=alert(1)>");
    await userEvent.click(screen.getByRole("button", { name: "Acknowledge" }));
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent(/modified/));
    expect(calls).toContain("PATCH");
  });
});
