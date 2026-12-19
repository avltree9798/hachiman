import { useCallback, useEffect, useState } from "react";
import { ApiError, api } from "../api/client";
import type { AlertDetailData, AlertStatus } from "../api/types";
import { AlertStatusBadge, Badge, SeverityBadge } from "../components/Badge";
import { AddException } from "../components/AddException";
import { ProcessChain, RelatedAlerts } from "../components/Investigation";
import { Button } from "../components/Button";
import { Card, CardBody, CardHeader } from "../components/Card";
import { IconArrowLeft } from "../components/Icons";
import { Page, PageHeader } from "../components/Layout";
import { ErrorState, Skeleton } from "../components/States";
import { Mono } from "../components/Table";
import { Menu, type MenuItem } from "../components/Menu";
import { relative, shortTime } from "../lib/format";

export function AlertDetail({ id, canWrite, isAdmin = false }: { id: string; canWrite: boolean; isAdmin?: boolean }) {
  const [notice, setNotice] = useState<string | null>(null);
  const [alert, setAlert] = useState<AlertDetailData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const [excepting, setExcepting] = useState(false);

  const load = useCallback(async () => {
    try { setAlert(await api.alert(id)); setError(null); } catch (e) { setError(e instanceof ApiError ? e.message : "Couldn't load this alert."); }
  }, [id]);
  useEffect(() => { void load(); }, [load]);

  const transition = async (status: AlertStatus, reason?: string) => {
    if (!alert) return;
    setBusy(true);
    try {
      await api.patchAlert(alert.id, { status, reason, expected_version: alert.version });
      await load();
    } catch (e) {
      setError(e instanceof ApiError && e.status === 409 ? `${e.message} (someone else changed this alert)` : "Update failed.");
    } finally { setBusy(false); }
  };

  const back = <a href="#/alerts" className="mb-2 inline-flex items-center gap-1 text-xs text-muted hover:text-ink"><IconArrowLeft />All alerts</a>;
  if (!alert) {
    return <><PageHeader title="Alert" back={back} /><Page><ErrorState error={error} onRetry={() => void load()} />{!error && <Card><Skeleton label="Loading alert" /></Card>}</Page></>;
  }

  const contain = async () => {
    if (!alert?.target_sha256) return;
    if (!confirm("Kill every process running this executable on the Mac and quarantine the file? Apple system binaries are never touched.")) return;
    setBusy(true);
    try {
      await api.issueAction(alert.device_id, { action: "contain_executable", params: { sha256: alert.target_sha256, quarantine: true } });
      setNotice("Containment sent. The result appears under Response actions on the device's page.");
    } catch (e) { setError(e instanceof ApiError ? e.message : "Couldn't send containment."); } finally { setBusy(false); }
  };
  const canContain = isAdmin && alert.platform === "macos" && !!alert.target_sha256;
  const more: MenuItem[] = [
    ...(canWrite && alert.status !== "false_positive" ? [{ label: "Mark as false positive", disabled: busy, onSelect: () => void transition("false_positive", "false positive") }] : []),
    ...(isAdmin ? [{ label: "Add exception…", disabled: busy, onSelect: () => setExcepting(true) }] : []),
  ];
  const actions = (canWrite || canContain || isAdmin) && (
    <>
      {canContain && <Button disabled={busy} variant="danger" onClick={() => void contain()}>Contain executable</Button>}
      {canWrite && alert.status === "open" && <Button disabled={busy} onClick={() => void transition("acknowledged")}>Acknowledge</Button>}
      {canWrite && alert.status !== "resolved" && <Button disabled={busy} variant="primary" onClick={() => void transition("resolved", "resolved by analyst")}>Resolve</Button>}
      {canWrite && (alert.status === "resolved" || alert.status === "false_positive") && <Button disabled={busy} onClick={() => void transition("open", "reopened by analyst")}>Reopen</Button>}
      {more.length > 0 && <Menu label="More alert actions" trigger="More" items={more} />}
    </>
  );

  return (
    <>
      <PageHeader back={back} title={alert.summary} actions={actions}
        description={<span className="inline-flex flex-wrap items-center gap-2"><SeverityBadge severity={alert.reported_severity} /><AlertStatusBadge status={alert.status} /><Badge>confidence {alert.confidence}</Badge><Mono>{alert.rule_id} v{alert.rule_version}</Mono></span>} />
      <Page>
        <ErrorState error={error} />
        {notice && <p role="status" className="rounded-md border border-line bg-surface px-3 py-2 text-sm">{notice} <a className="underline" href={`#/device/${alert.device_id}`}>Open device</a></p>}
        {excepting && (
          <Card>
            <CardHeader title="Add an exception" description="For trusted software this rule keeps flagging. Applies to new alerts on every device."
              actions={<Button size="sm" variant="ghost" onClick={() => setExcepting(false)}>Cancel</Button>} />
            <CardBody>
              <AddException ruleId={alert.rule_id} evidence={alert.evidence} targetSha256={alert.target_sha256}
                onDone={(m) => { setExcepting(false); setNotice(m); }} />
            </CardBody>
          </Card>
        )}
        <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_20rem]">
          <div className="min-w-0 space-y-4">
            <ProcessChain evidence={alert.evidence} />
            <RelatedAlerts alertId={alert.id} />
            <Card>
              <details className="group">
                <summary className="flex cursor-pointer list-none items-center justify-between px-4 py-3">
                  <span><span className="text-sm font-semibold">Raw evidence</span> <span className="text-xs text-muted">· redacted excerpt; full evidence remains on the device</span></span>
                  <svg aria-hidden viewBox="0 0 20 20" className="h-4 w-4 text-muted transition-transform group-open:rotate-180" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="m6 8 4 4 4-4" /></svg>
                </summary>
                <CardBody className="border-t border-line">
                  <pre className="max-h-96 overflow-auto rounded-md bg-subtle p-3 font-mono text-xs leading-relaxed">{JSON.stringify(alert.evidence, null, 2)}</pre>
                </CardBody>
              </details>
            </Card>
            <Card>
              <CardHeader title="Notes" />
              {alert.notes.length === 0 ? <p className="px-4 py-3 text-sm text-muted">No notes yet. Notes are visible to everyone on this deployment.</p> : (
                <ol className="divide-y divide-line">
                  {alert.notes.map((n) => (
                    <li key={n.id} className="px-4 py-3">
                      <p className="text-2xs text-muted"><span title={shortTime(n.created_at)}>{relative(n.created_at)}</span> · {n.author_id.slice(0, 8)}</p>
                      <p className="mt-1 whitespace-pre-wrap break-words">{n.text}</p>
                    </li>
                  ))}
                </ol>
              )}
              {canWrite && (
                <form className="flex gap-2 border-t border-line p-3" onSubmit={(e) => {
                  e.preventDefault();
                  void api.addNote(alert.id, note).then(() => { setNote(""); return load(); }).catch(() => setError("Couldn't add the note."));
                }}>
                  <label className="sr-only" htmlFor="note">Add a note</label>
                  <input id="note" placeholder="Add a note…" maxLength={2048} value={note} onChange={(e) => setNote(e.target.value)}
                    className="h-8 flex-1 rounded-md border border-line bg-surface px-2.5 text-sm placeholder:text-muted focus:border-accent" />
                  <Button type="submit" disabled={!note.trim()}>Add note</Button>
                </form>
              )}
            </Card>
          </div>
          <Card className="h-fit">
            <CardHeader title="Details" />
            <dl className="divide-y divide-line text-sm">
              {([
                ["Occurrences", <span className="tnum">{alert.count}</span>],
                ["First seen", shortTime(alert.first_seen_at)],
                ["Last seen", shortTime(alert.last_seen_at)],
                ["Received", shortTime(alert.cloud_created_at)],
                ["Platform", alert.platform === "ios" ? "iOS" : "macOS"],
                ["Device", <a href={`#/device/${alert.device_id}`} className="hover:underline"><Mono>{alert.device_id.slice(0, 8)}</Mono></a>],
                ...(alert.target_sha256 ? [["Executable SHA-256", <Mono title={alert.target_sha256}>{alert.target_sha256.slice(0, 16)}…</Mono>] as const] : []),
                ["Alert ID", <Mono title={alert.id}>{alert.id.slice(0, 8)}</Mono>],
              ] as const).map(([k, v]) => (
                <div key={k} className="flex justify-between gap-3 px-4 py-2"><dt className="text-muted">{k}</dt><dd className="text-right">{v}</dd></div>
              ))}
            </dl>
          </Card>
        </div>
      </Page>
    </>
  );
}
