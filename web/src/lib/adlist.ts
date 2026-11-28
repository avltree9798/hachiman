/** Checks an ad-blocking list in the browser before upload. Same rules as the phone's
 * AdListSafety (the phone checks again and also compiles the list with WebKit). */

export const CHUNK_BYTES = 192 * 1024; // must match the console (services/content_lists.py)
export const MAX_RULES = 150_000;
export const MAX_BYTES = 8 * 1024 * 1024;

// Ordinary pages a site-wide ad rule must never match. Pattern-matched only, never
// requested (the dashboard contacts no external origin), hence no literal URLs here.
const PROBES = [
  "www.apple.com/", "en.wikipedia.org/wiki/Special:Random", "www.bbc.co.uk/news", "github.com/avltree9798/hachiman",
  "www.google.com/search?q=weather+london", "cdn.jsdelivr.net/npm/react@18.3.1/umd/react.production.min.js",
  "fonts.googleapis.com/css2?family=Inter:wght@400;700", "www.youtube.com/watch?v=jNQXAC9IVRw",
  "example.com:8443/path/1/index.html", "news.ycombinator.com/item?id=1",
].map((p) => `https:${"//"}${p}`);
const ROOT_SELECTORS = new Set(["html", "body", "*", "main", "div", "#root", "#app", "#__next", "head", "article", "section"]);

export type ListCheck = { ok: true; rules: number } | { ok: false; problem: string; examples: string[] };

type Rule = { trigger?: Record<string, unknown>; action?: Record<string, unknown> };

function offence(r: Rule): string | null {
  const t = r.trigger, a = r.action;
  if (!t || !a || typeof a.type !== "string") return "malformed rule";
  if (t["if-domain"] !== undefined || t["if-top-url"] !== undefined) return null;
  const filter = typeof t["url-filter"] === "string" ? (t["url-filter"] as string) : "";
  if (a.type === "css-display-none" && typeof a.selector === "string"
    && a.selector.split(",").some((s) => ROOT_SELECTORS.has(s.trim().toLowerCase()))) return `hides ${a.selector} on ${filter}`;
  if (a.type !== "block") return null;
  let re: RegExp;
  try { re = new RegExp(filter, t["url-filter-is-case-sensitive"] === true ? "" : "i"); } catch { return null; }
  const hit = PROBES.find((u) => re.test(u));
  return hit ? `${filter} blocks ${hit}` : null;
}

export function checkAdList(text: string, byteLength: number): ListCheck {
  if (byteLength > MAX_BYTES) return { ok: false, problem: "The file is larger than 8 MB.", examples: [] };
  let rules: unknown;
  try { rules = JSON.parse(text); } catch { return { ok: false, problem: "This isn't valid JSON.", examples: [] }; }
  if (!Array.isArray(rules) || rules.length === 0 || !rules.every((r) => r && typeof r === "object" && !Array.isArray(r))) {
    return { ok: false, problem: "This isn't a Safari content-blocker list (a JSON array of rules).", examples: [] };
  }
  if (rules.length > MAX_RULES) return { ok: false, problem: `${rules.length.toLocaleString()} rules; Safari allows 150,000.`, examples: [] };
  if (text.includes("+js(")) return { ok: false, problem: "It contains uBlock “+js(…)” scriptlets, which Safari can't run. Clean it with scripts/build-adblock-rules.sh first.", examples: [] };
  const bad = (rules as Rule[]).map(offence).filter((x): x is string => x !== null);
  if (bad.length) return { ok: false, problem: `${bad.length} rule${bad.length === 1 ? "" : "s"} would break ordinary sites.`, examples: bad.slice(0, 5) };
  return { ok: true, rules: rules.length };
}

export function chunks(bytes: Uint8Array): Uint8Array[] {
  const out: Uint8Array[] = [];
  for (let i = 0; i < bytes.length; i += CHUNK_BYTES) out.push(bytes.subarray(i, i + CHUNK_BYTES));
  return out;
}

export function toBase64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
