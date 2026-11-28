import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiClient, ApiError } from "../src/api/client";

function mockFetch(status: number, body: unknown, headers: Record<string, string> = {}) {
  const fn = vi.fn(async () => new Response(body === undefined ? null : JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } }));
  vi.stubGlobal("fetch", fn);
  return fn;
}

afterEach(() => vi.unstubAllGlobals());

describe("ApiClient", () => {
  it("uses same-origin credentials and never sends tokens from storage", async () => {
    const f = mockFetch(200, { role: "viewer" });
    await new ApiClient().me();
    const [url, init] = f.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/me");
    expect(init.credentials).toBe("same-origin");
    expect(new Headers(init.headers).get("authorization")).toBeNull();
  });

  it("adds CSRF and JSON headers on mutations", async () => {
    const f = mockFetch(200, { id: "a", status: "resolved", version: 2 });
    await new ApiClient().patchAlert("6f1c102b-0000-4000-8000-000000000001", { status: "resolved", reason: "x", expected_version: 1 });
    const [, init] = f.mock.calls[0] as unknown as [string, RequestInit];
    const h = new Headers(init.headers);
    expect(init.method).toBe("PATCH");
    expect(h.get("x-hachiman-csrf")).toBe("1");
    expect(h.get("content-type")).toBe("application/json");
  });

  it("maps the error envelope including request id", async () => {
    mockFetch(409, { error: { code: "conflict", message: "alert was modified", request_id: "rid-1" } });
    await expect(new ApiClient().patchAlert("6f1c102b-0000-4000-8000-000000000001", { status: "resolved", expected_version: 1 }))
      .rejects.toMatchObject({ status: 409, code: "conflict", requestId: "rid-1" });
  });

  it("rejects non-UUID path parameters before any request", async () => {
    const f = mockFetch(200, {});
    await expect(new ApiClient().alert("../../audit")).rejects.toBeInstanceOf(ApiError);
    expect(f).not.toHaveBeenCalled();
  });

  it("encodes query parameters and drops empty filters", async () => {
    const f = mockFetch(200, { items: [], next_cursor: null });
    await new ApiClient().alerts({ status: "open", severity: "", cursor: "a&b=c" });
    expect((f.mock.calls[0] as unknown as [string])[0]).toBe("/api/v1/alerts?status=open&cursor=a%26b%3Dc");
  });
});
