import { renderHook } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { usePolling } from "../src/hooks/usePolling";

afterEach(() => { vi.useRealTimers(); Object.defineProperty(document, "visibilityState", { value: "visible", configurable: true }); });

describe("usePolling", () => {
  it("polls every 60 s only while visible", async () => {
    vi.useFakeTimers();
    const fn = vi.fn(async () => {});
    renderHook(() => usePolling(fn, 60_000));
    await vi.advanceTimersByTimeAsync(0);
    expect(fn).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(fn).toHaveBeenCalledTimes(2);
    Object.defineProperty(document, "visibilityState", { value: "hidden", configurable: true });
    document.dispatchEvent(new Event("visibilitychange"));
    await vi.advanceTimersByTimeAsync(180_000);
    expect(fn).toHaveBeenCalledTimes(2);
  });

  it("backs off after errors", async () => {
    vi.useFakeTimers();
    const fn = vi.fn(async () => { throw new Error("down"); });
    renderHook(() => usePolling(fn, 60_000));
    await vi.advanceTimersByTimeAsync(0);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(fn).toHaveBeenCalledTimes(1);  // next attempt delayed beyond the base interval
    await vi.advanceTimersByTimeAsync(60_000);
    expect(fn).toHaveBeenCalledTimes(2);
  });
});
