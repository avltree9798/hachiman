import { useCallback, useEffect, useState, type FormEvent } from "react";
import { ApiError, api } from "../api/client";
import type { AlertException, ChannelKind, NotificationChannel, Severity } from "../api/types";
import { Badge } from "../components/Badge";
import { Button } from "../components/Button";
import { Card, CardBody, CardHeader } from "../components/Card";
import { Page, PageHeader } from "../components/Layout";
import { EmptyState, ErrorState } from "../components/States";
import { Mono } from "../components/Table";
import { relative } from "../lib/format";

const SEVERITIES: Severity[] = ["low", "medium", "high", "critical"];
const KINDS: { value: ChannelKind; label: string; placeholder: string }[] = [
  { value: "slack", label: "Slack", placeholder: "hooks.slack.com/services/…" },
  { value: "discord", label: "Discord", placeholder: "discord.com/api/webhooks/…" },
  { value: "webhook", label: "Webhook / SIEM", placeholder: "siem.example.com/services/collector" },
];
const MATCH: Record<AlertException["match_type"], string> = { sha256: "File SHA-256", signing_id: "Signing ID", team_id: "Team ID", path_prefix: "Path under" };
const input = "h-8 rounded-md border border-line bg-surface px-2.5 text-sm text-ink focus:border-accent";

function statusTone(s: string | null) { return s === "sent" ? "ok" : s ? "danger" : "neutral"; }

/** Admin settings: where alerts are delivered, and which known-good software is excepted. */
export function Settings() {
  const [channels, setChannels] = useState<NotificationChannel[] | null>(null);
  const [exceptions, setExceptions] = useState<AlertException[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [secret, setSecret] = useState<string | null>(null);
  const [form, setForm] = useState({ name: "", kind: "slack" as ChannelKind, url: "", min_severity: "high" as Severity, auth_header: "", include_evidence: false });

  const load = useCallback(async () => {
    try {
      const [c, e] = await Promise.all([api.channels(), api.exceptions()]);
      setChannels(c.items); setExceptions(e.items);
    } catch (err) { setError(err instanceof ApiError ? err.message : "Couldn't load settings."); }
  }, []);
  useEffect(() => { void load(); }, [load]);
  const fail = (e: unknown, fallback: string) => setError(e instanceof ApiError ? e.message : fallback);

  const add = async (e: FormEvent) => {
    e.preventDefault();
    setError(null); setNotice(null); setSecret(null);
    const hook = form.kind === "webhook";
    try {
      const c = await api.createChannel({ name: form.name.trim(), kind: form.kind, url: form.url.trim(), min_severity: form.min_severity,
        ...(hook && form.auth_header.trim() ? { auth_header: form.auth_header.trim() } : {}), ...(hook ? { include_evidence: form.include_evidence } : {}) });
      if (c.signing_secret) setSecret(c.signing_secret);
      setForm({ ...form, name: "", url: "", auth_header: "" });
      void load();
    } catch (err) { fail(err, "Couldn't add the channel."); }
  };
  const test = async (c: NotificationChannel) => {
    try { const r = await api.testChannel(c.id); setNotice(r.result === "sent" ? `Test sent to ${c.name}.` : `${c.name} didn't accept the test (${r.result}).`); void load(); }
    catch (err) { fail(err, "Couldn't send the test."); }
  };
  const toggle = async (c: NotificationChannel) => { try { await api.updateChannel(c.id, { enabled: !c.enabled }); void load(); } catch (err) { fail(err, "Couldn't update the channel."); } };
  const removeChannel = async (c: NotificationChannel) => {
    if (!confirm(`Remove ${c.name}? Alerts stop going there.`)) return;
    try { await api.deleteChannel(c.id); void load(); } catch (err) { fail(err, "Couldn't remove the channel."); }
  };
  const removeException = async (x: AlertException) => {
    if (!confirm(`Remove this exception? ${x.rule_id} alerts matching it will alert again.`)) return;
    try { await api.deleteException(x.id); void load(); } catch (err) { fail(err, "Couldn't remove the exception."); }
  };
  const kind = KINDS.find((k) => k.value === form.kind)!;

  return (
    <>
      <PageHeader title="Settings" description="Where alerts go, and which known-good software rules should ignore." />
      <Page>
        <ErrorState error={error} />
        {notice && <p role="status" className="text-sm">{notice}</p>}
        <Card>
          <CardHeader title="Alert notifications" description="New alerts at or above a channel's severity are sent within seconds and retried if the channel is down." />
          <CardBody className="space-y-3 text-sm">
            {secret && (
              <div role="status" className="rounded-md border border-line bg-subtle p-3">
                <p className="font-medium">Signing secret (shown once)</p>
                <p className="text-xs text-muted">Verify X-Hachiman-Signature = sha256=HMAC-SHA256(secret, X-Hachiman-Timestamp + "." + body).</p>
                <Mono>{secret}</Mono>
              </div>
            )}
            {channels && channels.length > 0 && (
              <ul className="divide-y divide-line rounded-md border border-line">
                {channels.map((c) => (
                  <li key={c.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                    <span className="flex flex-wrap items-center gap-2">
                      <span className="font-medium">{c.name}</span>
                      <Badge>{KINDS.find((k) => k.value === c.kind)?.label}</Badge>
                      <span className="text-xs text-muted">{c.min_severity}+ · {c.url}</span>
                      {!c.enabled && <Badge tone="warn">Paused</Badge>}
                      {c.last_status && <Badge tone={statusTone(c.last_status)}>{c.last_status === "sent" ? `Sent ${relative(c.last_sent_at)}` : c.last_status}</Badge>}
                    </span>
                    <span className="flex gap-2">
                      <Button size="sm" onClick={() => void test(c)}>Send test</Button>
                      <Button size="sm" variant="ghost" onClick={() => void toggle(c)}>{c.enabled ? "Pause" : "Resume"}</Button>
                      <Button size="sm" variant="danger" onClick={() => void removeChannel(c)}>Remove</Button>
                    </span>
                  </li>
                ))}
              </ul>
            )}
            <form onSubmit={(e) => void add(e)} className="grid gap-2 md:grid-cols-[9rem_8rem_1fr_7rem_auto] md:items-end">
              <label className="flex flex-col gap-1 text-xs text-muted">Name<input className={input} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="SOC channel" /></label>
              <label className="flex flex-col gap-1 text-xs text-muted">Type
                <select className={`select ${input} pr-7`} value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value as ChannelKind })}>
                  {KINDS.map((k) => <option key={k.value} value={k.value}>{k.label}</option>)}
                </select>
              </label>
              <label className="flex flex-col gap-1 text-xs text-muted">URL<input className={`${input} font-mono`} value={form.url} onChange={(e) => setForm({ ...form, url: e.target.value })} placeholder={kind.placeholder} /></label>
              <label className="flex flex-col gap-1 text-xs text-muted">Minimum
                <select className={`select ${input} pr-7`} value={form.min_severity} onChange={(e) => setForm({ ...form, min_severity: e.target.value as Severity })}>
                  {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
                </select>
              </label>
              <Button type="submit" variant="primary" disabled={!form.name.trim() || !form.url.trim()}>Add channel</Button>
              {form.kind === "webhook" && (
                <div className="flex flex-wrap items-end gap-3 md:col-span-5">
                  <label className="flex min-w-60 flex-1 flex-col gap-1 text-xs text-muted">Authorization header (optional, e.g. "Splunk &lt;token&gt;")
                    <input className={`${input} font-mono`} type="password" autoComplete="off" value={form.auth_header} onChange={(e) => setForm({ ...form, auth_header: e.target.value })} />
                  </label>
                  <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={form.include_evidence} onChange={(e) => setForm({ ...form, include_evidence: e.target.checked })} />Include evidence</label>
                </div>
              )}
            </form>
            <p className="text-xs text-muted">Slack and Discord URLs contain a token: the console only ever shows them masked.</p>
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="Exceptions" description="Known-good software a rule keeps flagging. Add them from an alert's page; matching alerts become false positives with no notification or automatic response." />
          {!exceptions ? <p className="px-4 py-3 text-sm text-muted">Loading…</p> : exceptions.length === 0 ? <EmptyState title="No exceptions" /> : (
            <ul className="divide-y divide-line">
              {exceptions.map((x) => (
                <li key={x.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2 text-sm">
                  <span className="min-w-0">
                    <span className="font-medium">{x.rule_id === "*" ? "Every rule" : x.rule_id}</span>
                    <span className="text-muted"> · {MATCH[x.match_type]} </span>
                    <Mono>{x.value.length > 64 ? `${x.value.slice(0, 64)}…` : x.value}</Mono>
                    <span className="block text-xs text-muted">{x.reason} · {x.hits} hit{x.hits === 1 ? "" : "s"}{x.expires_at ? ` · expires ${relative(x.expires_at)}` : ""}</span>
                  </span>
                  <Button size="sm" variant="danger" onClick={() => void removeException(x)}>Remove</Button>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </Page>
    </>
  );
}
