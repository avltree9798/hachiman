import { useCallback, useEffect, useMemo, useState } from "react";
import { ApiError, api } from "../api/client";
import type { GroupPolicy, PolicySettings, RuleInfo, Severity } from "../api/types";
import { Badge, SeverityBadge } from "../components/Badge";
import { Button } from "../components/Button";
import { Card, CardBody, CardHeader } from "../components/Card";
import { Page, PageHeader } from "../components/Layout";
import { EmptyState, ErrorState, Skeleton } from "../components/States";
import { Mono, Table, Td, Th, Tr } from "../components/Table";
import { relative } from "../lib/format";
import { ContentHistory } from "./Simple";

const SEVERITIES: Severity[] = ["informational", "low", "medium", "high", "critical"];
const EMPTY: PolicySettings = { disabled_rules: [], severity_overrides: {}, allow_live_shell: false, blocked_domains: [], blocked_ips: [], auto_response: {} };
const lines = (text: string) => [...new Set(text.split("\n").map((l) => l.trim().toLowerCase()).filter(Boolean))];

function PolicyEditor({ policy, rules, isAdmin, onSaved }: {
  policy: GroupPolicy; rules: RuleInfo[]; isAdmin: boolean; onSaved: (p: GroupPolicy) => void;
}) {
  const [draft, setDraft] = useState<PolicySettings>({ ...EMPTY, ...policy.settings });
  const [domainsText, setDomainsText] = useState((policy.settings.blocked_domains ?? []).join("\n"));
  const [ipsText, setIpsText] = useState((policy.settings.blocked_ips ?? []).join("\n"));
  const [status, setStatus] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    setDraft({ ...EMPTY, ...policy.settings });
    setDomainsText((policy.settings.blocked_domains ?? []).join("\n"));
    setIpsText((policy.settings.blocked_ips ?? []).join("\n"));
  }, [policy.scope, policy.version, policy.settings]);
  useEffect(() => { setStatus(null); }, [policy.scope]);  // keep "Saved…" visible after a save

  const disabled = new Set(draft.disabled_rules);
  const toggle = (id: string) => {
    const next = new Set(disabled);
    if (next.has(id)) next.delete(id); else next.add(id);
    setDraft({ ...draft, disabled_rules: [...next].sort() });
  };
  const setSeverity = (r: RuleInfo, value: string) => {
    const o = { ...draft.severity_overrides };
    if (value === "" || value === r.severity) delete o[r.id]; else o[r.id] = value as Severity;
    setDraft({ ...draft, severity_overrides: o });
  };
  const effective: PolicySettings = { ...draft, blocked_domains: lines(domainsText), blocked_ips: lines(ipsText) };
  const dirty = JSON.stringify(effective) !== JSON.stringify({ ...EMPTY, ...policy.settings });
  const save = async () => {
    setBusy(true);
    try {
      const saved = await api.saveGroupPolicy(policy.scope, effective, policy.version);
      setStatus({ tone: "ok", text: `Saved version ${saved.version}. Devices pick it up at their next check-in (within 15 minutes).` });
      onSaved({ ...policy, settings: saved.settings, version: saved.version, updated_at: saved.updated_at });
    } catch (e) {
      setStatus({ tone: "error", text: e instanceof ApiError ? e.message : "Couldn't save the policy." });
    } finally { setBusy(false); }
  };

  return (
    <Card>
      <CardHeader
        title={policy.name}
        description={policy.scope === "default"
          ? "Applies to every device without a group policy of its own."
          : "Applies to this group's devices and replaces the default policy for them."}
        actions={<span className="text-xs text-muted">version {policy.version}{policy.updated_at ? ` · ${relative(policy.updated_at)}` : ""}</span>} />
      <Table label={`Rules in ${policy.name}`}>
        <thead><tr><Th>On</Th><Th>Rule</Th><Th>Severity</Th><Th>Automatic response</Th></tr></thead>
        <tbody>
          {rules.map((r) => (
            <Tr key={r.id}>
              <Td className="w-12">
                <input type="checkbox" aria-label={`${r.id} enabled`} checked={!disabled.has(r.id)} disabled={!isAdmin} onChange={() => toggle(r.id)}
                  className="h-4 w-4 accent-[rgb(var(--accent))]" />
              </Td>
              <Td>
                <p className={`font-medium ${disabled.has(r.id) ? "text-muted line-through" : ""}`}>{r.title}</p>
                <p className="text-xs text-muted"><Mono>{r.id}</Mono> · {r.description}</p>
              </Td>
              <Td className="whitespace-nowrap">
                {isAdmin ? (
                  <select aria-label={`${r.id} severity`} value={draft.severity_overrides[r.id] ?? ""} onChange={(e) => setSeverity(r, e.target.value)}
                    className="select h-7 rounded-md border border-line bg-surface pl-2 pr-7 text-xs text-ink focus:border-accent">
                    <option value="">Default ({r.severity})</option>
                    {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
                  </select>
                ) : <SeverityBadge severity={draft.severity_overrides[r.id] ?? r.severity} />}
              </Td>
              <Td className="whitespace-nowrap">
                <select aria-label={`${r.id} automatic response`} disabled={!isAdmin} value={draft.auto_response?.[r.id] ?? ""}
                  onChange={(e) => {
                    const a = { ...(draft.auto_response ?? {}) };
                    if (e.target.value) a[r.id] = e.target.value as "contain" | "contain_and_quarantine"; else delete a[r.id];
                    setDraft({ ...draft, auto_response: a });
                  }}
                  className="select h-7 rounded-md border border-line bg-surface pl-2 pr-7 text-xs text-ink focus:border-accent">
                  <option value="">None</option>
                  <option value="contain">Kill processes</option>
                  <option value="contain_and_quarantine">Kill + quarantine file</option>
                </select>
              </Td>
            </Tr>
          ))}
        </tbody>
      </Table>
      <CardBody className="space-y-3 border-t border-line">
        <label className="flex items-start gap-2 text-sm">
          <input type="checkbox" checked={draft.allow_live_shell} disabled={!isAdmin}
            onChange={(e) => setDraft({ ...draft, allow_live_shell: e.target.checked })} className="mt-0.5 h-4 w-4 accent-[rgb(var(--accent))]" />
          <span>
            <span className="font-medium">Allow live shell</span>
            <span className="block text-xs text-muted">Admins may open a recorded shell session on these Macs. Each Mac must also opt in locally (sudo hachimanctl shell allow); the console can't turn that on.</span>
          </span>
        </label>
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="flex flex-col gap-1 text-sm"><span className="font-medium">Blocked domains</span>
            <span className="text-xs text-muted">One per line; subdomains are blocked too. Enforced by the network filter on each Mac; attempts raise NET-001.</span>
            <textarea aria-label="Blocked domains" value={domainsText} disabled={!isAdmin} rows={4} onChange={(e) => setDomainsText(e.target.value)} placeholder="c2.example"
              className="rounded-md border border-line bg-surface px-2.5 py-2 font-mono text-xs text-ink focus:border-accent" />
          </label>
          <label className="flex flex-col gap-1 text-sm"><span className="font-medium">Blocked IP addresses</span>
            <span className="text-xs text-muted">IPv4 or IPv6, one per line.</span>
            <textarea aria-label="Blocked IP addresses" value={ipsText} disabled={!isAdmin} rows={4} onChange={(e) => setIpsText(e.target.value)} placeholder="203.0.113.9"
              className="rounded-md border border-line bg-surface px-2.5 py-2 font-mono text-xs text-ink focus:border-accent" />
          </label>
        </div>
        {isAdmin && (
          <div className="flex flex-wrap items-center gap-3">
            <Button variant="primary" disabled={busy || !dirty} onClick={() => void save()}>Save policy</Button>
            {dirty && <Button variant="ghost" onClick={() => {
              setDraft({ ...EMPTY, ...policy.settings });
              setDomainsText((policy.settings.blocked_domains ?? []).join("\n"));
              setIpsText((policy.settings.blocked_ips ?? []).join("\n"));
            }}>Discard changes</Button>}
          </div>
        )}
        {status && <p role={status.tone === "error" ? "alert" : "status"} className={`text-sm ${status.tone === "error" ? "text-danger" : "text-muted"}`}>{status.text}</p>}
      </CardBody>
    </Card>
  );
}

/** Per-group policy (signed and delivered to devices) plus the root-signed detection content history. */
export function PoliciesPage({ isAdmin }: { isAdmin: boolean }) {
  const [rules, setRules] = useState<RuleInfo[] | null>(null);
  const [policies, setPolicies] = useState<GroupPolicy[]>([]);
  const [groups, setGroups] = useState<{ id: string; name: string }[]>([]);
  const [selected, setSelected] = useState("default");
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [r, p] = await Promise.all([api.rules(), api.groupPolicies()]);
      setRules(r.items.filter((x) => x.platforms.includes("macos")));
      setPolicies(p.items);
      setGroups(p.groups);
      setError(null);
    } catch (e) { setError(e instanceof ApiError ? e.message : "Couldn't load policies."); }
  }, []);
  useEffect(() => { void load(); }, [load]);

  const unconfigured = groups.filter((g) => !policies.some((p) => p.scope === g.id));
  const current = useMemo(() => {
    const found = policies.find((p) => p.scope === selected);
    if (found) return found;
    const g = groups.find((x) => x.id === selected);
    const base = policies.find((p) => p.scope === "default")?.settings ?? EMPTY;
    return g ? { scope: g.id, name: g.name, settings: base, version: 0, updated_at: null } : undefined;
  }, [policies, groups, selected]);

  return (
    <>
      <PageHeader title="Policies" description="Choose which detections run, at what severity, and which response options are allowed, for all devices or per group." />
      <Page>
        <ErrorState error={error} onRetry={() => void load()} />
        {!rules ? <Card><Skeleton label="Loading policies" /></Card> : (
          <div className="grid gap-3 lg:grid-cols-[14rem_1fr]">
            <Card className="self-start">
              <nav aria-label="Policies" className="flex flex-col p-1">
                {policies.map((p) => (
                  <button key={p.scope} type="button" onClick={() => setSelected(p.scope)} aria-current={selected === p.scope}
                    className={`rounded-md px-3 py-2 text-left text-sm ${selected === p.scope ? "bg-subtle font-medium text-ink" : "text-muted hover:text-ink"}`}>
                    {p.name}
                    {p.settings.allow_live_shell && <Badge tone="warn">shell</Badge>}
                  </button>
                ))}
              </nav>
              {isAdmin && unconfigured.length > 0 && (
                <div className="border-t border-line p-3">
                  <label className="flex flex-col gap-1 text-xs text-muted">Add a policy for
                    <select value="" onChange={(e) => e.target.value && setSelected(e.target.value)}
                      className="select h-8 rounded-md border border-line bg-surface pl-2 pr-7 text-sm text-ink focus:border-accent">
                      <option value="">Choose a group…</option>
                      {unconfigured.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
                    </select>
                  </label>
                </div>
              )}
            </Card>
            {current ? (
              <PolicyEditor policy={current} rules={rules} isAdmin={isAdmin}
                onSaved={(p) => setPolicies((prev) => [...prev.filter((x) => x.scope !== p.scope), p].sort((a, b) => (a.scope === "default" ? -1 : b.scope === "default" ? 1 : a.name.localeCompare(b.name))))} />
            ) : <Card><EmptyState title="Choose a policy" /></Card>}
          </div>
        )}
        <ContentHistory />
      </Page>
    </>
  );
}
