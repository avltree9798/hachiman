import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ForensicsView } from "../src/components/ForensicsView";

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

describe("ForensicsView", () => {
  const output = {
    captured_at: "2026-11-28T12:00:00Z", window_days: 7, truncated: false,
    persistence: [
      { plistPath: "/Users/bob/Library/LaunchAgents/com.evil.plist", label: "com.evil", executablePath: "/tmp/.x", signatureStatus: "unsigned", plistSHA256: "ab".repeat(32) },
      { plistPath: "/Library/LaunchAgents/com.apple.x.plist", label: "com.apple.x", executablePath: "/usr/bin/x", signatureStatus: "apple", plistSHA256: "cd".repeat(32) },
    ],
    users: [{ user: "bob", downloads: { status: "ok", items: [{ name: "invoice.dmg", modified_at: "2026-11-28T11:00:00Z", quarantine_agent: "Safari", sha256: "ef".repeat(32) }] },
      quarantine_events: { status: "ok", items: [{ at: "2026-11-28T11:00:00Z", agent: "com.apple.Safari", origin_host: "evil.example" }] } }],
  };

  it("shows downloads and origins, and removes a login item by exact path and hash", () => {
    const onRemove = vi.fn();
    render(<ForensicsView output={output} isAdmin={true} onRemove={onRemove} />);
    expect(screen.getByText("invoice.dmg")).toBeInTheDocument();
    expect(screen.getByText("evil.example")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Remove com.apple.x" })).toBeNull();  // Apple's own items are never offered
    fireEvent.click(screen.getByRole("button", { name: "Remove com.evil" }));
    expect(onRemove).toHaveBeenCalledWith("/Users/bob/Library/LaunchAgents/com.evil.plist", "ab".repeat(32), "com.evil");
  });

  it("offers no removal to non-admins", () => {
    render(<ForensicsView output={output} isAdmin={false} onRemove={vi.fn()} />);
    expect(screen.queryByRole("button", { name: /Remove/ })).toBeNull();
  });
});
