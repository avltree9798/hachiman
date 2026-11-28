import type { ExceptionMatch } from "../api/types";

export interface ExceptionSuggestion { match_type: ExceptionMatch; value: string; label: string }

/** Values in an alert that an exception could match, most specific first. Same keys the console matches on. */
export function exceptionSuggestions(evidence: unknown, targetSha256?: string | null): ExceptionSuggestion[] {
  const found: Record<ExceptionMatch, Set<string>> = { sha256: new Set(), signing_id: new Set(), team_id: new Set(), path_prefix: new Set() };
  const keys: Record<string, ExceptionMatch> = { sha256: "sha256", executable_sha256: "sha256", signing_id: "signing_id", team_id: "team_id",
    executable_path: "path_prefix", path: "path_prefix" };
  const walk = (v: unknown, depth: number) => {
    if (depth > 6 || v === null || typeof v !== "object") return;
    for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
      if (typeof x === "string" && keys[k]) found[keys[k]].add(x);
      else walk(x, depth + 1);
    }
  };
  walk(evidence, 0);
  if (targetSha256) found.sha256.add(targetSha256);
  const out: ExceptionSuggestion[] = [];
  for (const v of found.sha256) if (/^[0-9a-f]{64}$/.test(v)) out.push({ match_type: "sha256", value: v, label: `This exact file (SHA-256 ${v.slice(0, 12)}…)` });
  for (const v of found.signing_id) out.push({ match_type: "signing_id", value: v, label: `Anything signed as ${v}` });
  for (const v of found.team_id) if (/^[A-Z0-9]{10}$/.test(v)) out.push({ match_type: "team_id", value: v, label: `Anything signed by team ${v}` });
  for (const v of found.path_prefix) {
    // Prefer the enclosing .app bundle, so updates of the same app stay covered.
    const app = v.match(/^(.*?\.app)(\/|$)/)?.[1];
    const prefix = app ?? v;
    if (prefix.split("/").filter(Boolean).length >= 2) out.push({ match_type: "path_prefix", value: prefix, label: `Anything under ${prefix}` });
  }
  return out;
}
