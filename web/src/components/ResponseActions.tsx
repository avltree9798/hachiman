import { useCallback, useEffect, useState, type FormEvent } from "react";
import { ApiError, api } from "../api/client";
import type { ActionName, ActionRecord, ActionStatus } from "../api/types";
import { relative, shortTime } from "../lib/format";
import { Badge, type Tone } from "./Badge";
import { Button } from "./Button";
import { ForensicsView } from "./ForensicsView";
import { Card, CardBody, CardHeader } from "./Card";
import { EmptyState } from "./States";
import { Menu, type MenuItem } from "./Menu";

export const ACTION_LABELS: Record<ActionName, string> = {
  collect_diagnostics: "Collect diagnostics", collect_processes: "Process list", collect_software: "Software inventory", collect_network: "Recent connections", contain_executable: "Contain executable", isolate: "Isolate from network", release: "Release from isolation",
  kill_process: "Kill process", quarantine_file: "Quarantine file", kill_process_tree: "Kill process tree",
  remove_persistence: "Remove login item", collect_forensics: "Forensic snapshot", scan_files: "Scan for known malware",
};
const STATUS: Record<ActionStatus, [string, Tone]> = {
  pending: ["Waiting for the device", "neutral"], delivered: ["Running on the device", "accent"], succeeded: ["Succeeded", "ok"],
  failed: ["Failed", "danger"], rejected: ["Refused by the device", "warn"], cancelled: ["Cancelled", "neutral"], expired: ["Expired", "neutral"],
};
/** Device-side reasons, in plain English. Unknown codes are shown as-is (as text). */
const DETAIL: Record<string, string> = {
  sensor_unavailable: "The sensor isn't installed on this Mac yet, so process and file actions can't run.",
  network_filter_unavailable: "The Hachiman network filter isn't installed on this Mac yet (install the Hachiman app).",
  responder_unavailable: "The Hachiman responder isn't installed on this Mac (re-run the installer).",
  shell_not_enabled_on_device: "This Mac hasn't opted in to live shell (sudo hachimanctl shell allow).",
  shell_not_allowed_by_policy: "This device's policy doesn't allow live shell.",
  process_mismatch: "That process had already exited or its ID was reused, so nothing was killed.",
  protected_process: "That process is protected (launchd or Hachiman itself) and wasn't killed.",
  hash_mismatch: "The file's SHA-256 didn't match, so it wasn't moved.",
  isolation_unavailable: "Network isolation isn't installed on this Mac yet.",
  bad_signature: "The command's signature didn't verify, so it was not run. If you replaced the console's signing key (ACTION_SIGNING_KEY), run sudo hachimanctl fleet repin on this Mac.",
  unknown_key: "The command was signed with a key this Mac doesn't trust, so it was not run. If you replaced the console's signing key, run sudo hachimanctl fleet repin on this Mac.",
  trust_mismatch: "A Hachiman root component on this Mac trusts a different console key. Run sudo hachimanctl fleet repin on this Mac.",
  replayed: "This command had already been received. It was not run again.",
  expired: "The command arrived after it expired.", wrong_device: "The command was for a different device.",
  wrong_deployment: "The command came from a different deployment.", invalid_params: "The Mac refused the parameters.",
};
const PID_MIN = 2, PID_MAX = 99_999;
const input = "h-8 w-full rounded-md border border-line bg-surface px-2.5 text-sm text-ink focus:border-accent";

function describe(a: ActionRecord): string {
  if (a.action === "kill_process" || a.action === "kill_process_tree") return `PID ${String(a.params.pid)}`;
  if (a.action === "remove_persistence") return String(a.params.path ?? "");
  if (a.action === "quarantine_file") return String(a.params.path ?? "");
  return "";
}

type RawProc = [number, number, number, number, number, number, number, boolean];
type ProcRow = [number, number, number, number, string | null, string | null, string | null, boolean];

/** The Mac sends paths/teams/signing IDs once in `strings` and rows refer to them by index (-1 = none). */
function decodeProcesses(output: Record<string, unknown>): ProcRow[] {
  const strings = Array.isArray(output.strings) ? (output.strings as unknown[]).map(String) : [];
  const at = (i: unknown) => (typeof i === "number" && i >= 0 && i < strings.length ? strings[i]! : null);
  return (Array.isArray(output.processes) ? (output.processes as RawProc[]) : [])
    .filter((r) => Array.isArray(r) && r.length === 8)
    .map((r) => [Number(r[0]), Number(r[1]), Number(r[2]), Number(r[3]), at(r[4]), at(r[5]), at(r[6]), r[7] === true]);
}

function ProcessTable({ output, isAdmin, onKill, onKillTree }: { output: Record<string, unknown>; isAdmin: boolean; onKill: (pid: number, start: number) => void;
  onKillTree: (pid: number, start: number) => void }) {
  const [filter, setFilter] = useState("");
  const rows = decodeProcesses(output);
  const q = filter.trim().toLowerCase();
  const shown = rows.filter((r) => !q || String(r[0]) === q || `${r[4] ?? ""} ${r[6] ?? ""} ${r[5] ?? ""}`.toLowerCase().includes(q)).slice(0, 500);
  return (
    <div className="mt-2 space-y-2">
      <input aria-label="Filter processes" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter by name, path, team or PID"
        className="h-8 w-full rounded-md border border-line bg-surface px-2.5 text-sm text-ink focus:border-accent" />
      <div className="max-h-96 overflow-auto rounded-md border border-line">
        <table className="w-full text-xs">
          <thead className="sticky top-0 bg-subtle text-left text-muted"><tr><th className="px-2 py-1">PID</th><th className="px-2 py-1">User</th><th className="px-2 py-1">Executable</th><th className="px-2 py-1">Signed by</th>{isAdmin && <th />}</tr></thead>
          <tbody className="divide-y divide-line">
            {shown.map((r) => (
              <tr key={`${r[0]}-${r[3]}`}>
                <td className="px-2 py-1 font-mono tnum">{r[0]}</td>
                <td className="px-2 py-1 tnum">{r[2] === 0 ? "root" : r[2]}</td>
                <td className="px-2 py-1 font-mono break-all">{r[4] ?? "?"}</td>
                <td className="px-2 py-1">{r[7] ? "Apple" : r[5] ? <span className="font-mono">{r[5]}</span> : <span className="text-danger">unsigned</span>}</td>
                {isAdmin && <td className="whitespace-nowrap px-2 py-1 text-right">{r[0] > 1 && <>
                  <Button size="sm" variant="ghost" aria-label={`Kill ${r[0]}`} onClick={() => onKill(r[0], r[3])}>Kill</Button>
                  <Button size="sm" variant="ghost" aria-label={`Kill tree ${r[0]}`} onClick={() => onKillTree(r[0], r[3])}>Tree</Button>
                </>}</td>}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="text-xs text-muted">{rows.length} processes, newest first{output.truncated ? ` (truncated: the oldest ${Number(output.total ?? 0) - rows.length} aren't shown)` : ""}{shown.length < rows.length && !q ? "; showing the first 500" : ""}.</p>
    </div>
  );
}

function SoftwareTable({ output }: { output: Record<string, unknown> }) {
  const [filter, setFilter] = useState("");
  const strings = Array.isArray(output.strings) ? (output.strings as unknown[]).map(String) : [];
  const at = (i: unknown) => (typeof i === "number" && i >= 0 && i < strings.length ? strings[i]! : null);
  const apps = (Array.isArray(output.apps) ? (output.apps as unknown[][]) : []).filter((r) => Array.isArray(r) && r.length === 7)
    .map((r) => ({ name: at(r[0]) ?? "?", id: at(r[1]), version: at(r[2]), path: at(r[3]), team: at(r[4]), sig: at(r[5]) ?? "unknown", notarized: r[6] === true }));
  const q = filter.trim().toLowerCase();
  const shown = apps.filter((a) => !q || `${a.name} ${a.id ?? ""} ${a.team ?? ""} ${a.path ?? ""}`.toLowerCase().includes(q));
  return (
    <div className="mt-2 space-y-2">
      <input aria-label="Filter software" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter by name, bundle ID or team"
        className="h-8 w-full rounded-md border border-line bg-surface px-2.5 text-sm text-ink focus:border-accent" />
      <div className="max-h-96 overflow-auto rounded-md border border-line">
        <table className="w-full text-xs">
          <thead className="sticky top-0 bg-subtle text-left text-muted"><tr><th className="px-2 py-1">App</th><th className="px-2 py-1">Version</th><th className="px-2 py-1">Signed by</th><th className="px-2 py-1">Notarized</th></tr></thead>
          <tbody className="divide-y divide-line">
            {shown.map((a) => (
              <tr key={a.path ?? a.name}>
                <td className="px-2 py-1"><span className="font-medium">{a.name}</span> <span className="font-mono text-muted">{a.id}</span></td>
                <td className="px-2 py-1 tnum">{a.version ?? "?"}</td>
                <td className="px-2 py-1">{a.sig === "apple" ? "Apple" : a.sig === "valid" ? <span className="font-mono">{a.team}</span> : <span className="text-danger">{a.sig}</span>}</td>
                <td className="px-2 py-1">{a.notarized ? "yes" : <span className="text-danger">not notarized</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="text-xs text-muted">{apps.length} apps{output.truncated ? " (truncated)" : ""}.</p>
    </div>
  );
}

const VERDICT: Record<string, string> = { allow: "allowed", blocked_policy: "blocked by policy", blocked_isolation: "blocked (isolated)" };

function ConnectionsTable({ output }: { output: Record<string, unknown> }) {
  const strings = Array.isArray(output.strings) ? (output.strings as unknown[]).map(String) : [];
  const at = (i: unknown) => (typeof i === "number" && i >= 0 && i < strings.length ? strings[i]! : null);
  const rows = (Array.isArray(output.connections) ? (output.connections as unknown[][]) : []).filter((r) => Array.isArray(r) && r.length === 8)
    .slice(0, 500).map((r) => ({ t: Number(r[0]), pid: Number(r[1]), app: at(r[2]), host: at(r[3]), addr: at(r[4]), port: Number(r[5]), proto: at(r[6]), verdict: at(r[7]) ?? "?" }));
  return (
    <div className="mt-2 max-h-96 overflow-auto rounded-md border border-line">
      <table className="w-full text-xs">
        <thead className="sticky top-0 bg-subtle text-left text-muted"><tr><th className="px-2 py-1">When</th><th className="px-2 py-1">App</th><th className="px-2 py-1">Destination</th><th className="px-2 py-1">Verdict</th></tr></thead>
        <tbody className="divide-y divide-line">
          {rows.map((r, i) => (
            <tr key={i} className={r.verdict === "blocked_policy" ? "bg-danger/5" : ""}>
              <td className="px-2 py-1 whitespace-nowrap text-muted">{relative(new Date(r.t / 1000).toISOString())}</td>
              <td className="px-2 py-1 font-mono">{r.app ?? `pid ${r.pid}`}</td>
              <td className="px-2 py-1 font-mono break-all"><span>{r.host ?? r.addr ?? "?"}</span><span className="text-muted">:{r.port} {r.proto}</span></td>
              <td className={`px-2 py-1 ${r.verdict === "allow" ? "text-muted" : "text-danger"}`}>{VERDICT[r.verdict] ?? r.verdict}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

type Handlers = { onKill: (pid: number, start: number) => void; onKillTree: (pid: number, start: number) => void;
  onRemove: (path: string, sha256: string, label: string) => void };

function ActionRow({ a, isAdmin, onCancel, onKill, onKillTree, onRemove }: { a: ActionRecord; isAdmin: boolean; onCancel: (a: ActionRecord) => void } & Handlers) {
  const [open, setOpen] = useState(false);
  const isProcs = a.action === "collect_processes" && !!a.result?.output;
  const isSoftware = a.action === "collect_software" && !!a.result?.output;
  const isNetwork = a.action === "collect_network" && !!a.result?.output;
  const isForensics = a.action === "collect_forensics" && !!a.result?.output;
  const [label, tone] = STATUS[a.status] ?? [a.status, "neutral"];
  const detail = a.result?.detail ? (DETAIL[a.result.detail] ?? a.result.detail) : null;
  return (
    <li className="px-4 py-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0">
          <p className="font-medium">{ACTION_LABELS[a.action] ?? a.action}</p>
          <p className="truncate text-xs text-muted">{describe(a)}{a.reason ? ` · ${a.reason}` : ""} · <span title={shortTime(a.created_at)}>{relative(a.created_at)}</span></p>
        </div>
        <div className="flex items-center gap-2">
          <Badge tone={tone}>{label}</Badge>
          {isAdmin && a.status === "pending" && <Button size="sm" variant="ghost" onClick={() => onCancel(a)}>Cancel</Button>}
          {a.result?.output && <Button size="sm" variant="ghost" aria-expanded={open} onClick={() => setOpen(!open)}>
            {isProcs ? (open ? "Hide processes" : "Show processes") : isSoftware ? (open ? "Hide software" : "Show software")
              : isNetwork ? (open ? "Hide connections" : "Show connections") : isForensics ? (open ? "Hide snapshot" : "Show snapshot")
              : (open ? "Hide output" : "Show output")}</Button>}
        </div>
      </div>
      {detail && <p className="mt-1 text-sm text-muted">{detail}</p>}
      {open && a.result?.output && (isProcs ? <ProcessTable output={a.result.output} isAdmin={isAdmin} onKill={onKill} onKillTree={onKillTree} />
        : isSoftware ? <SoftwareTable output={a.result.output} /> : isNetwork ? <ConnectionsTable output={a.result.output} />
        : isForensics ? <ForensicsView output={a.result.output} isAdmin={isAdmin} onRemove={onRemove} /> : (
        <pre className="mt-2 max-h-80 overflow-auto rounded-md bg-subtle p-3 font-mono text-xs">{JSON.stringify(a.result.output, null, 2)}</pre>
      ))}
    </li>
  );
}

/** Signed response actions for one Mac: issue (admins), history and results (everyone). */
export function ResponseActions({ deviceId, isAdmin }: { deviceId: string; isAdmin: boolean }) {
  const [items, setItems] = useState<ActionRecord[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notConfigured, setNotConfigured] = useState(false);
  const [form, setForm] = useState<"kill" | "quarantine" | null>(null);
  const [pid, setPid] = useState("");
  const [start, setStart] = useState("");
  const [path, setPath] = useState("");
  const [sha, setSha] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const page = await api.deviceActions(deviceId);
      if (!Array.isArray(page?.items)) throw new ApiError(500, "invalid_response", "unexpected response");
      setItems(page.items); setError(null);
    } catch (e) {
      if (e instanceof ApiError && e.code === "action_channel_not_configured") setNotConfigured(true);
      else setError(e instanceof ApiError ? e.message : "Couldn't load actions.");
    }
  }, [deviceId]);
  useEffect(() => { void load(); }, [load]);
  // Refresh while anything is in flight.
  const inFlight = items?.some((a) => a.status === "pending" || a.status === "delivered") ?? false;
  useEffect(() => {
    if (!inFlight) return;
    const t = setInterval(() => void load(), 5000);
    return () => clearInterval(t);
  }, [inFlight, load]);

  const send = async (action: ActionName, params: Record<string, unknown>, question: string) => {
    if (!confirm(question)) return false;
    setBusy(true);
    try { await api.issueAction(deviceId, { action, params }); await load(); return true; } catch (e) {
      setError(e instanceof ApiError ? e.message : "Couldn't send the action."); return false;
    } finally { setBusy(false); }
  };
  const cancel = async (a: ActionRecord) => {
    if (!confirm(`Cancel "${ACTION_LABELS[a.action]}"?`)) return;
    try { await api.cancelAction(a.id); } catch (e) { setError(e instanceof ApiError ? e.message : "Couldn't cancel."); }
    await load();
  };
  const submitKill = async (e: FormEvent) => {
    e.preventDefault();
    const p = Number(pid), s = Number(start);
    if (!Number.isInteger(p) || p < PID_MIN || p > PID_MAX) return setError(`Process ID must be between ${PID_MIN} and ${PID_MAX}.`);
    if (!Number.isSafeInteger(s) || s < 1) return setError("Process start time must be a positive whole number (from the alert's process details).");
    setError(null);
    if (await send("kill_process", { pid: p, start_time: s }, `Kill process ${p}? The Mac only kills it if its start time still matches.`)) setForm(null);
  };
  const submitQuarantine = async (e: FormEvent) => {
    e.preventDefault();
    if (!path.startsWith("/") || path.includes("/../") || path.length > 1024) return setError("Path must be an absolute path without '..'.");
    if (!/^[0-9a-f]{64}$/.test(sha)) return setError("SHA-256 must be 64 lowercase hex characters.");
    setError(null);
    if (await send("quarantine_file", { path, sha256: sha }, `Quarantine ${path}? The Mac only moves it if its SHA-256 matches.`)) setForm(null);
  };

  if (notConfigured) {
    return (
      <Card>
        <CardHeader title="Response actions" />
        <EmptyState title="Response actions aren't enabled on this deployment">An administrator needs to set the action-signing key (scripts/set-action-signing-key.sh).</EmptyState>
      </Card>
    );
  }
  const more: MenuItem[] = [
    { label: "List software", onSelect: () => void send("collect_software", {}, "List the apps installed on this Mac?") },
    { label: "Recent connections", onSelect: () => void send("collect_network", {}, "Show this Mac's recent network connections?") },
    { label: "Collect diagnostics", onSelect: () => void send("collect_diagnostics", {}, "Collect diagnostics from this Mac?") },
    { label: "Kill process…", separatorBefore: true, onSelect: () => setForm("kill") },
    { label: "Quarantine file…", onSelect: () => setForm("quarantine") },
  ].map((i) => ({ ...i, disabled: busy }));
  return (
    <Card>
      <CardHeader title="Response actions" actions={<span className="text-xs text-muted" title="Signed by the console and verified by the Mac before it acts. Each action runs at most once and expires after 10 minutes.">Signed · expires in 10 min</span>} />
      {isAdmin && (
        <CardBody className="space-y-3 border-b border-line">
          <div className="flex flex-wrap items-center gap-2">
            <Button disabled={busy} onClick={() => void send("collect_processes", {}, "List the processes running on this Mac?")}>List processes</Button>
            <Button disabled={busy} onClick={() => void send("collect_forensics", {}, "Collect a forensic snapshot (login items, recent downloads and where they came from)?")}>Forensic snapshot</Button>
            <Button disabled={busy} onClick={() => void send("scan_files", {}, "Scan this Mac's Downloads, shared and temporary folders, apps and login items for known malware? Only matches are reported.")}>Scan for malware</Button>
            <Menu label="More actions" trigger="More" align="left" items={more} />
          </div>
          <div className="flex flex-wrap items-center gap-2 border-t border-line pt-3">
            <span className="mr-auto text-xs text-muted">Network containment: only this console stays reachable.</span>
            <Button size="sm" disabled={busy} onClick={() => void send("release", {}, "Release this Mac from network isolation?")}>Release from isolation</Button>
            <Button size="sm" disabled={busy} variant="danger" onClick={() => void send("isolate", {}, "Isolate this Mac? It will only be able to reach this console until released.")}>Isolate from network</Button>
          </div>
          {form === "kill" && (
            <form onSubmit={(e) => void submitKill(e)} className="grid gap-2 sm:grid-cols-[1fr_2fr_auto] sm:items-end">
              <label className="text-xs text-muted">Process ID<input className={input} inputMode="numeric" value={pid} onChange={(e) => setPid(e.target.value.trim())} /></label>
              <label className="text-xs text-muted">Process start time (µs)<input className={input} inputMode="numeric" value={start} onChange={(e) => setStart(e.target.value.trim())} /></label>
              <span className="flex gap-2"><Button type="submit" variant="danger" disabled={busy}>Send kill</Button><Button type="button" variant="ghost" onClick={() => setForm(null)}>Cancel</Button></span>
            </form>
          )}
          {form === "quarantine" && (
            <form onSubmit={(e) => void submitQuarantine(e)} className="grid gap-2 sm:grid-cols-[2fr_2fr_auto] sm:items-end">
              <label className="text-xs text-muted">File path<input className={input} value={path} onChange={(e) => setPath(e.target.value)} /></label>
              <label className="text-xs text-muted">SHA-256<input className={`${input} font-mono`} value={sha} onChange={(e) => setSha(e.target.value.trim().toLowerCase())} /></label>
              <span className="flex gap-2"><Button type="submit" variant="danger" disabled={busy}>Send quarantine</Button><Button type="button" variant="ghost" onClick={() => setForm(null)}>Cancel</Button></span>
            </form>
          )}
          {error && <p role="alert" className="text-sm text-danger">{error}</p>}
        </CardBody>
      )}
      {!isAdmin && error && <p role="alert" className="px-4 pt-3 text-sm text-danger">{error}</p>}
      <h3 className="px-4 pt-3 text-xs font-medium uppercase tracking-wide text-muted">Activity</h3>
      {items === null ? <p className="px-4 py-3 text-sm text-muted">Loading…</p> : items.length === 0 ? <p className="px-4 py-3 text-sm text-muted">No actions yet.</p> : (
        <ul className="divide-y divide-line">{items.map((a) => <ActionRow key={a.id} a={a} isAdmin={isAdmin} onCancel={(x) => void cancel(x)}
          onKill={(pid, start) => void send("kill_process", { pid, start_time: start }, `Kill process ${pid}? The Mac only kills it if its start time still matches.`)}
          onKillTree={(pid, start) => void send("kill_process_tree", { pid, start_time: start }, `Kill process ${pid} and everything it started? Protected processes are skipped.`)}
          onRemove={(path, sha256, label) => void send("remove_persistence", { path, sha256 }, `Remove the login item ${label}? It's stopped and its plist is moved to the quarantine vault (restorable). The Mac only acts if the file is unchanged.`)} />)}</ul>
      )}
    </Card>
  );
}
