import { useCallback, useEffect, useState, type FormEvent } from "react";
import { ApiError, api } from "../api/client";
import type { HuntDetail, HuntRow, HuntType } from "../api/types";
import { Badge } from "../components/Badge";
import { Button } from "../components/Button";
import { Card, CardBody, CardHeader } from "../components/Card";
import { Page, PageHeader } from "../components/Layout";
import { EmptyState, ErrorState } from "../components/States";
import { useGroups } from "../hooks/useGroups";
import { relative } from "../lib/format";

const TYPES: { value: HuntType; label: string; hint: string }[] = [
  { value: "sha256", label: "File hash (SHA-256)", hint: "Running processes, login items and installed apps whose executable has this hash." },
  { value: "bundle_id", label: "App (bundle ID)", hint: "Installed apps with this bundle identifier, e.g. com.example.app." },
  { value: "persistence_label", label: "Login item (launchd label)", hint: "Launch agents and daemons with this label." },
  { value: "path", label: "File path", hint: "Whether this exact path exists, with its hash." },
];
const input = "h-8 rounded-md border border-line bg-surface px-2.5 text-sm text-ink focus:border-accent";

function validate(type: HuntType, v: string): string | null {
  if (type === "sha256" && !/^[0-9a-f]{64}$/.test(v)) return "A SHA-256 is 64 lowercase hex characters.";
  if ((type === "bundle_id" || type === "persistence_label") && !/^[\x21-\x7e]{1,255}$/.test(v)) return "Use the identifier exactly, without spaces.";
  if (type === "path" && (!v.startsWith("/") || v.split("/").includes(".."))) return "Use an absolute path without '..'.";
  return null;
}

function Match({ m }: { m: Record<string, unknown> }) {
  const where = String(m.where ?? "");
  const extra = where === "process" ? `PID ${String(m.pid)}` : where === "persistence" ? String(m.label ?? "") : where === "filesystem" ? String(m.kind ?? "") : String(m.version ?? "");
  return <li className="font-mono text-xs"><Badge>{where}</Badge> <span>{String(m.path ?? "")}</span>{extra && <span className="text-muted"> · {extra}</span>}</li>;
}

/** Fleet hunting: a signed, read-only query run on every Mac (or a group) by its root responder. */
export function Hunts({ isAdmin }: { isAdmin: boolean }) {
  const groups = useGroups();
  const [type, setType] = useState<HuntType>("sha256");
  const [value, setValue] = useState("");
  const [group, setGroup] = useState("");
  const [recent, setRecent] = useState<HuntRow[] | null>(null);
  const [current, setCurrent] = useState<HuntDetail | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadRecent = useCallback(async () => {
    try { setRecent((await api.hunts()).items); } catch (e) { setError(e instanceof ApiError ? e.message : "Couldn't load hunts."); }
  }, []);
  useEffect(() => { void loadRecent(); }, [loadRecent]);
  const open = useCallback(async (huntId: string) => {
    try { setCurrent(await api.hunt(huntId)); } catch (e) { setError(e instanceof ApiError ? e.message : "Couldn't load the hunt."); }
  }, []);
  // Keep refreshing until every targeted Mac has answered.
  useEffect(() => {
    if (!current || current.summary.completed >= current.summary.devices) return;
    const t = setInterval(() => void open(current.id), 5000);
    return () => clearInterval(t);
  }, [current, open]);

  const start = async (e: FormEvent) => {
    e.preventDefault();
    const v = value.trim();
    const problem = validate(type, v);
    if (problem) return setError(problem);
    setError(null);
    try {
      const h = await api.startHunt(group ? { type, value: v, group_id: group } : { type, value: v });
      const skipped = [h.skipped_unsupported ? `${h.skipped_unsupported} iPhone${h.skipped_unsupported === 1 ? "" : "s"} skipped` : "",
        h.skipped_over_limit ? `${h.skipped_over_limit} Mac${h.skipped_over_limit === 1 ? "" : "s"} over this plan's per-hunt limit (target a group)` : ""].filter(Boolean).join("; ");
      setNotice(`Sent to ${h.targeted} Mac${h.targeted === 1 ? "" : "s"}${skipped ? `. ${skipped}` : ""}.`);
      await open(h.id);
      void loadRecent();
    } catch (err) { setError(err instanceof ApiError ? err.message : "Couldn't start the hunt."); }
  };

  return (
    <>
      <PageHeader title="Hunt" description="Ask every Mac (or one group) whether it has a file, app or login item. Read-only; each Mac verifies the signed request." />
      <Page>
        <ErrorState error={error} />
        {isAdmin && (
          <Card>
            <CardBody>
              <form onSubmit={(e) => void start(e)} className="grid gap-2 md:grid-cols-[12rem_1fr_10rem_auto] md:items-end">
                <label className="flex flex-col gap-1 text-xs text-muted">Look for
                  <select value={type} onChange={(e) => setType(e.target.value as HuntType)} className={`select ${input} pr-7`}>
                    {TYPES.map((t) => <option key={t.value} value={t.value}>{t.label}</option>)}
                  </select>
                </label>
                <label className="flex flex-col gap-1 text-xs text-muted">Value
                  <input value={value} onChange={(e) => setValue(e.target.value)} className={`${input} font-mono`} />
                </label>
                <label className="flex flex-col gap-1 text-xs text-muted">Where
                  <select value={group} onChange={(e) => setGroup(e.target.value)} className={`select ${input} pr-7`}>
                    <option value="">All Macs</option>
                    {groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
                  </select>
                </label>
                <Button variant="primary" type="submit">Start hunt</Button>
              </form>
              <p className="mt-2 text-xs text-muted">{TYPES.find((t) => t.value === type)?.hint}</p>
              {notice && <p role="status" className="mt-2 text-sm">{notice}</p>}
            </CardBody>
          </Card>
        )}
        {current && (
          <Card>
            <CardHeader title={`${TYPES.find((t) => t.value === current.type)?.label}: ${current.value}`}
              description={`${current.summary.with_matches} of ${current.summary.devices} Macs matched · ${current.summary.completed} answered`} />
            <ul className="divide-y divide-line">
              {current.devices.map((d) => (
                <li key={d.device_id} className="px-4 py-3">
                  <div className="flex items-center justify-between gap-2">
                    <a href={`#/device/${d.device_id}`} className="font-medium hover:underline">{d.label ?? d.device_id.slice(0, 8)}</a>
                    {d.matches.length > 0 ? <Badge tone="danger">{d.matches.length} match{d.matches.length === 1 ? "" : "es"}</Badge>
                      : d.status === "succeeded" ? <span className="text-xs text-muted">Nothing found</span>
                      : <span className="text-xs text-muted">{d.status === "pending" || d.status === "delivered" ? "Waiting for the Mac…" : `${d.status}${d.detail ? `: ${d.detail}` : ""}`}</span>}
                  </div>
                  {d.matches.length > 0 && <ul className="mt-1 space-y-1">{d.matches.slice(0, 50).map((m, i) => <Match key={i} m={m} />)}</ul>}
                </li>
              ))}
            </ul>
          </Card>
        )}
        <Card>
          <CardHeader title="Recent hunts" />
          {!recent ? <p className="px-4 py-3 text-sm text-muted">Loading…</p> : recent.length === 0 ? <EmptyState title="No hunts yet" /> : (
            <ul className="divide-y divide-line">
              {recent.map((h) => (
                <li key={h.id} className="flex items-center justify-between gap-2 px-4 py-2 text-sm">
                  <button type="button" className="min-w-0 truncate text-left font-mono hover:underline" onClick={() => void open(h.id)}>{h.type}: {h.value}</button>
                  <span className="whitespace-nowrap text-xs text-muted">{h.targeted} Macs · {relative(h.created_at)}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </Page>
    </>
  );
}
