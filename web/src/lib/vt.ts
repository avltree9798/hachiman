/** A small VT100 subset for the live shell: enough for command-line work, with
 *  no DOM or HTML involved (output is rendered as plain text, never markup). */
export class Screen {
  private buf: string[][] = [[]];
  private cx = 0;
  private cy = 0;
  private state: "text" | "esc" | "csi" | "osc" = "text";
  private params = "";

  constructor(public cols = 120, public rows = 32, private maxLines = 2000) {}

  lines(): string[] { return this.buf.map((l) => l.join("")); }

  private get top(): number { return Math.max(0, this.buf.length - this.rows); }

  private line(y: number): string[] {
    while (this.buf.length <= y) this.buf.push([]);
    return this.buf[y]!;
  }

  private newline() {
    this.cy += 1;
    this.line(this.cy);
    if (this.buf.length > this.maxLines) {
      const drop = this.buf.length - this.maxLines;
      this.buf.splice(0, drop);
      this.cy -= drop;
    }
  }

  private put(ch: string) {
    if (this.cx >= this.cols) { this.cx = 0; this.newline(); }
    const l = this.line(this.cy);
    while (l.length < this.cx) l.push(" ");
    l[this.cx] = ch;
    this.cx += 1;
  }

  private csi(final: string) {
    const raw = this.params.replace(/^[?>]/, "");
    const nums = raw.split(";").map((p) => Math.min(Number.parseInt(p, 10) || 0, 10_000));
    const n = Math.max(1, nums[0] ?? 1);
    const l = this.line(this.cy);
    switch (final) {
      case "A": this.cy = Math.max(this.top, this.cy - n); break;
      case "B": this.cy = Math.min(this.top + this.rows - 1, this.cy + n); this.line(this.cy); break;
      case "C": this.cx = Math.min(this.cols - 1, this.cx + n); break;
      case "D": this.cx = Math.max(0, this.cx - n); break;
      case "G": this.cx = Math.min(this.cols - 1, n - 1); break;
      case "H": case "f": {
        const r = Math.max(1, nums[0] ?? 1), c = Math.max(1, nums[1] ?? 1);
        this.cy = Math.min(this.top + this.rows - 1, this.top + r - 1);
        this.line(this.cy);
        this.cx = Math.min(this.cols - 1, c - 1);
        break;
      }
      case "K": {
        const mode = nums[0] ?? 0;
        if (mode === 0) l.length = Math.min(l.length, this.cx);
        else if (mode === 1) for (let i = 0; i <= this.cx && i < l.length; i++) l[i] = " ";
        else l.length = 0;
        break;
      }
      case "J": {
        const mode = nums[0] ?? 0;
        if (mode === 2 || mode === 3) {
          for (let y = this.top; y < this.buf.length; y++) this.buf[y] = [];
          // Start a fresh screen below the scrollback.
          for (let i = 0; i < this.rows; i++) this.buf.push([]);
          this.cy = this.top; this.cx = 0;
        } else if (mode === 0) {
          l.length = Math.min(l.length, this.cx);
          this.buf.length = this.cy + 1;
        }
        break;
      }
      default: break;  // colours (m), modes (h/l) and anything else: ignored
    }
  }

  write(data: string) {
    for (const ch of data) {
      const code = ch.codePointAt(0)!;
      if (this.state === "esc") {
        this.state = ch === "[" ? "csi" : ch === "]" ? "osc" : "text";
        this.params = "";
        continue;
      }
      if (this.state === "csi") {
        if (code >= 0x40 && code <= 0x7e) { this.csi(ch); this.state = "text"; }
        else if (this.params.length < 64) this.params += ch;
        continue;
      }
      if (this.state === "osc") {
        if (ch === "\x07") this.state = "text";
        else if (ch === "\x1b") this.state = "esc";  // ST = ESC \
        continue;
      }
      if (ch === "\x1b") { this.state = "esc"; continue; }
      if (ch === "\n") { this.newline(); continue; }
      if (ch === "\r") { this.cx = 0; continue; }
      if (ch === "\b") { this.cx = Math.max(0, this.cx - 1); continue; }
      if (ch === "\t") { const next = Math.min(this.cols - 1, (Math.floor(this.cx / 8) + 1) * 8); while (this.cx < next) this.put(" "); continue; }
      if (code < 0x20 || code === 0x7f) continue;  // other controls (bell, NUL…)
      this.put(ch);
    }
  }
}

const KEYS: Record<string, string> = {
  Enter: "\r", Backspace: "\x7f", Tab: "\t", Escape: "\x1b", Delete: "\x1b[3~",
  ArrowUp: "\x1b[A", ArrowDown: "\x1b[B", ArrowRight: "\x1b[C", ArrowLeft: "\x1b[D", Home: "\x1b[H", End: "\x1b[F",
  PageUp: "\x1b[5~", PageDown: "\x1b[6~",
};

/** Keyboard event -> bytes for the shell, or null to let the browser handle it. */
export function keyToInput(e: { key: string; ctrlKey: boolean; altKey: boolean; metaKey: boolean }): string | null {
  if (e.metaKey) return null;
  if (e.ctrlKey && e.key.length === 1) {
    const c = e.key.toLowerCase().charCodeAt(0);
    if (c >= 97 && c <= 122) return String.fromCharCode(c - 96);
    return null;
  }
  if (KEYS[e.key]) return KEYS[e.key]!;
  if (e.key.length === 1 || [...e.key].length === 1) return e.altKey ? `\x1b${e.key}` : e.key;
  return null;
}
