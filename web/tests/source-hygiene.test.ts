// @vitest-environment node
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((f: string) => (statSync(join(dir, f)).isDirectory() ? files(join(dir, f)) : [join(dir, f)]));
}

describe("source hygiene (REQ-CLD-001/011/027)", () => {
  const src = files(fileURLToPath(new URL("../src", import.meta.url))).filter((f) => /\.(ts|tsx)$/.test(f));
  it.each(src)("%s has no unsafe HTML, storage of secrets, eval or external origins", (f) => {
    const text = readFileSync(f, "utf8");
    expect(text).not.toMatch(/dangerouslySetInnerHTML|innerHTML\s*=|eval\(|new Function\(/);
    expect(text).not.toMatch(/localStorage|sessionStorage|indexedDB/);
    expect(text).not.toMatch(/https?:\/\/(?!www\.w3\.org)/);
  });
});
