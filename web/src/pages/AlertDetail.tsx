import { useCallback, useEffect, useState } from "react";
import { ApiError, api } from "../api/client";
import type { AlertDetailData, AlertStatus } from "../api/types";
import { AlertStatusBadge, Badge, SeverityBadge } from "../components/Badge";
import { Button } from "../components/Button";
import { Card, CardBody, CardHeader } from "../components/Card";
import { IconArrowLeft } from "../components/Icons";
import { Page, PageHeader } from "../components/Layout";
import { EmptyState, ErrorState, Skeleton } from "../components/States";
import { Mono } from "../components/Table";
import { relative, shortTime } from "../lib/format";

export function AlertDetail({ id, canWrite }: { id: string; canWrite: boolean }) {
  const [alert, setAlert] = useState<AlertDetailData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");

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

  const actions = canWrite && (
    <>
      {alert.status === "open" && <Button disabled={busy} onClick={() => void transition("acknowledged")}>Acknowledge</Button>}
      {alert.status !== "resolved" && <Button disabled={busy} variant="primary" onClick={() => void transition("resolved", "resolved by analyst")}>Resolve</Button>}
      {alert.status !== "false_positive" && <Button disabled={busy} variant="ghost" onClick={() => void transition("false_positive", "false positive")}>False positive</Button>}
      {(alert.status === "resolved" || alert.status === "false_positive") && <Button disabled={busy} onClick={() => void transition("open", "reopened by analyst")}>Reopen</Button>}
    </>
  );

  return (
    <>
      <PageHeader back={back} title={alert.summary} actions={actions}
        description={<span className="inline-flex flex-wrap items-center gap-2"><SeverityBadge severity={alert.reported_severity} /><AlertStatusBadge status={alert.status} /><Badge>confidence {alert.confidence}</Badge><Mono>{alert.rule_id} v{alert.rule_version}</Mono></span>} />
      <Page>
        <ErrorState error={error} />
        <div className="grid gap-3 lg:grid-cols-3">
          <div className="space-y-3 lg:col-span-2">
            <Card>
              <CardHeader title="Evidence" description="This is a bounded, redacted excerpt; full evidence remains on the device." />
              <CardBody>
                <pre className="max-h-96 overflow-auto rounded-md bg-subtle p-3 font-mono text-xs leading-relaxed">{JSON.stringify(alert.evidence, null, 2)}</pre>
              </CardBody>
            </Card>
            <Card>
              <CardHeader title="Notes" description="Visible to everyone with access to this deployment" />
              {alert.notes.length === 0 ? <EmptyState title="No notes yet" /> : (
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
                ["Device", <Mono>{alert.device_id.slice(0, 8)}</Mono>],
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
