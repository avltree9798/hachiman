import { describe, expect, it } from "vitest";
import { Screen, keyToInput } from "../src/lib/vt";

const show = (s: Screen) => s.lines().join("\n").replace(/\s+$/gm, "").replace(/\n+$/, "");

describe("terminal emulator", () => {
  it("prints text, newlines and carriage returns", () => {
    const s = new Screen(20, 5);
    s.write("hello\r\nworld\rW");
    expect(show(s)).toBe("hello\nWorld");
  });

  it("handles backspace and erase-to-end-of-line", () => {
    const s = new Screen(20, 5);
    s.write("abcdef\b\b\x1b[K");
    expect(show(s)).toBe("abcd");
  });

  it("strips colours and window-title sequences", () => {
    const s = new Screen(30, 5);
    s.write("\x1b]0;root@mac: ~\x07\x1b[1;32mok\x1b[0m done");
    expect(show(s)).toBe("ok done");
  });

  it("moves the cursor and clears the screen", () => {
    const s = new Screen(10, 3);
    s.write("aaaa\r\nbbbb\x1b[1;1HX\x1b[2CY");
    expect(show(s)).toBe("XaaY\nbbbb");
    s.write("\x1b[2J\x1b[HZ");
    expect(s.lines().slice(-3).map((l) => l.trim()).filter(Boolean)).toEqual(["Z"]);
  });

  it("wraps long lines and keeps bounded scrollback", () => {
    const s = new Screen(4, 2, 5);
    s.write("abcdefgh\r\n1\r\n2\r\n3\r\n4\r\n5\r\n6");
    expect(s.lines().length).toBeLessThanOrEqual(5);
    expect(show(s).endsWith("5\n6")).toBe(true);
    const w = new Screen(4, 3);
    w.write("abcdefg");
    expect(show(w)).toBe("abcd\nefg");
  });

  it("survives sequences split across writes and junk", () => {
    const s = new Screen(10, 3);
    s.write("a\x1b[3");
    s.write("1mb\x1b[99999999999999Zc");
    expect(show(s)).toBe("abc");
    s.write("\x00\x01");
    expect(show(s)).toBe("abc");
  });

  it("maps keys to terminal input", () => {
    const k = (key: string, mods: Partial<{ ctrlKey: boolean; altKey: boolean; metaKey: boolean }> = {}) =>
      keyToInput({ key, ctrlKey: false, altKey: false, metaKey: false, ...mods });
    expect(k("a")).toBe("a");
    expect(k("Enter")).toBe("\r");
    expect(k("Backspace")).toBe("\x7f");
    expect(k("c", { ctrlKey: true })).toBe("\x03");
    expect(k("d", { ctrlKey: true })).toBe("\x04");
    expect(k("ArrowUp")).toBe("\x1b[A");
    expect(k("Tab")).toBe("\t");
    expect(k("Escape")).toBe("\x1b");
    expect(k("Shift")).toBeNull();
    expect(k("v", { metaKey: true })).toBeNull();  // leave Cmd shortcuts (paste) to the browser
  });
});
