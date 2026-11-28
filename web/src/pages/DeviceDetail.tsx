import { useCallback, useEffect, useState } from "react";
import { ApiError, api } from "../api/client";
import { pushResultText } from "../lib/scan";
import { DeviceVulnerabilitiesCard } from "../components/Vulnerabilities";
import type { DeviceDetailData } from "../api/types";
import { AlertStatusBadge, Badge, SeverityBadge, StatusBadge, type Tone } from "../components/Badge";
import { Button } from "../components/Button";
import { LiveShell } from "../components/LiveShell";
import { ResponseActions } from "../components/ResponseActions";
import { Card, CardBody, CardHeader } from "../components/Card";
import { IconArrowLeft } from "../components/Icons";
import { Page, PageHeader } from "../components/Layout";
import { EmptyState, ErrorState, Skeleton } from "../components/States";
import { Mono, Table, Td, Th, Tr } from "../components/Table";
import { useGroups } from "../hooks/useGroups";
import { COVERAGE_LABELS, POSTURE_FACTS, findingsFromPosture } from "../lib/findings";
import { relative, shortTime } from "../lib/format";
import { deviceStatus, reasonText } from "../lib/status";

const RISK: Record<string, [string, Tone]> = {
  critical: ["Critical risk", "danger"], high: ["High risk", "danger"], medium: ["Medium risk", "warn"],
  low: ["Low risk", "accent"], no_issues_found: ["No issues found", "ok"],
};
const COVERAGE_TONE: Record<string, Tone> = { on: "ok", active: "ok", off: "warn", unavailable: "warn", user_configured: "accent" };

function Facts({ rows }: { rows: [string, React.ReactNode][] }) {
  return (
    <dl className="divide-y divide-line text-sm">
      {rows.map(([k, v]) => (
        <div key={k} className="flex justify-between gap-3 px-4 py-2"><dt className="text-muted">{k}</dt><dd className="text-right">{v}</dd></div>
      ))}
    </dl>
  );
}

export function DeviceDetail({ id, isAdmin }: { id: string; isAdmin: boolean }) {
  const [d, setD] = useState<DeviceDetailData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [scanNote, setScanNote] = useState<string | null>(null);
  const load = useCallback(async () => {
    try { setD(await api.device(id)); setError(null); } catch (e) { setError(e instanceof ApiError ? e.message : "Couldn't load this device."); }
  }, [id]);
  useEffect(() => { void load(); }, [load]);
  const groups = useGroups();

  const back = <a href="#/devices" className="mb-2 inline-flex items-center gap-1 text-xs text-muted hover:text-ink"><IconArrowLeft />All devices</a>;
  if (!d) return <><PageHeader title="Device" back={back} /><Page><ErrorState error={error} onRetry={() => void load()} />{!error && <Card><Skeleton label="Loading device" /></Card>}</Page></>;

  const ios = d.platform === "ios";
  const view = deviceStatus(d);
  const findings = findingsFromPosture(d.posture);
  const risk = typeof d.posture?.risk_level === "string" ? RISK[d.posture.risk_level] : undefined;
  const coverage = Object.entries(d.coverage?.coverage ?? {});
  const counters = Object.entries(d.coverage?.counters ?? {});
  const moveTo = async (groupId: string) => {
    try { await api.assignGroup(d.id, groupId || null); await load(); } catch (e) { setError(e instanceof ApiError ? e.message : "Couldn't change the group."); }
  };
  const groupControl = isAdmin && d.status === "active" ? (
    <select aria-label="Group" value={d.group?.id ?? ""} onChange={(e) => void moveTo(e.target.value)}
      className="select h-7 rounded-md border border-line bg-surface pl-2 pr-7 text-sm text-ink focus:border-accent">
      <option value="">Ungrouped</option>
      {groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
    </select>
  ) : (d.group?.name ?? "Ungrouped");
  const scanNow = async () => {
    setScanNote(null);
    try {
      const out = await api.scanDevice(d.id);
      setScanNote(pushResultText(out.result));
      await load();
    } catch (e) { setScanNote(e instanceof ApiError ? e.message : "Couldn't request a scan."); }
  };
  const revoke = async () => {
    if (!confirm("Revoke this device? It stops reporting immediately and must be re-enrolled.")) return;
    try { await api.revokeDevice(d.id); await load(); } catch { setError("Couldn't revoke the device."); }
  };

  return (
    <>
      <PageHeader back={back} title={d.label ?? `${ios ? "iPhone" : "Mac"} ${d.id.slice(0, 8)}`}
        description={<span className="inline-flex flex-wrap items-center gap-2"><StatusBadge view={view} /><span className="text-xs text-muted">{view.detail}</span></span>}
        actions={isAdmin && d.status === "active" && (
          <span className="flex gap-2">
            {ios && <Button onClick={() => void scanNow()} disabled={!d.push?.registered}
              title={d.push?.registered ? undefined : "This iPhone hasn't registered for pushes yet. Open the app once."}>Scan now</Button>}
            <Button variant="danger" onClick={() => void revoke()}>Revoke</Button>
          </span>
        )} />
      <Page>
        <ErrorState error={error} />
        {ios && (scanNote || d.push?.last_sent_at) && (
          <p role="status" className="text-sm text-muted">
            {scanNote ?? `Last scan request ${relative(d.push?.last_sent_at)}: ${pushResultText(d.push?.last_result)}`}
            {" "}Last report {relative(d.last_seen_at)}.
          </p>
        )}
        <div className="grid gap-3 lg:grid-cols-3">
          <div className="space-y-3 lg:col-span-2">
            {ios ? (
              <Card>
                <CardHeader title="Threat findings" description="From the device's last scan. Findings are explained and fixed on the device itself."
                  actions={risk && <Badge tone={risk[1]}>{risk[0]}</Badge>} />
                {findings.length === 0 ? <EmptyState title="No findings in the last scan">The device's supported checks passed. That isn't a guarantee it's uncompromised.</EmptyState> : (
                  <ul className="divide-y divide-line">
                    {findings.map((f) => (
                      <li key={f.id} className="px-4 py-3">
                        <div className="flex items-center justify-between gap-3">
                          <p className="font-medium" data-testid="finding-title">{f.title}</p>
                          <SeverityBadge severity={f.severity} />
                        </div>
                        {f.remediation && <p className="mt-1 text-sm text-muted">{f.remediation}</p>}
                      </li>
                    ))}
                  </ul>
                )}
              </Card>
            ) : (
              <Card>
                <CardHeader title="Sensor protection" description="Protected only while Full Disk Access verification is fresh, all subscriptions are active and the sensor is reporting." />
                <Facts rows={[
                  ["Reported status", d.last_reported_protection],
                  ["Reasons", reasonText(d.protection_reason) ?? "none"],
                  ["Full Disk Access", <Badge tone={d.fda_state === "granted" ? "ok" : "warn"}>{d.fda_state ?? "unknown"}</Badge>],
                  ["Last verified (device clock)", shortTime(d.fda_reported_verified_at)],
                  ["Evidence valid until (server clock)", shortTime(d.fda_valid_until)],
                ]} />
              </Card>
            )}
            {!ios && d.posture && (
              <Card>
                <CardHeader title="Security posture" description="This Mac's security settings, checked every 6 hours."
                  actions={risk && <Badge tone={risk[1]}>{risk[0]}</Badge>} />
                {findings.length === 0 ? <EmptyState title="No posture issues found" /> : (
                  <ul className="divide-y divide-line">
                    {findings.map((f) => (
                      <li key={f.id} className="px-4 py-3">
                        <div className="flex items-center justify-between gap-3">
                          <p className="font-medium" data-testid="posture-title">{f.title}</p>
                          <SeverityBadge severity={f.severity} />
                        </div>
                        {f.remediation && <p className="mt-1 text-sm text-muted">{f.remediation}</p>}
                      </li>
                    ))}
                  </ul>
                )}
                <Facts rows={Object.entries(POSTURE_FACTS).filter(([k]) => d.posture?.[k] !== undefined)
                  .map(([k, label]) => [label, <span className="tnum">{String(d.posture?.[k])}</span>])} />
              </Card>
            )}
            {!ios && <DeviceVulnerabilitiesCard deviceId={d.id} />}
            {!ios && d.status === "active" && <ResponseActions deviceId={d.id} isAdmin={isAdmin} />}
            {!ios && d.status === "active" && isAdmin && <LiveShell deviceId={d.id} />}
            <Card>
              <CardHeader title="Recent alerts" description="The 20 most recent from this device" />
              {d.recent_alerts.length === 0 ? <EmptyState title="No alerts from this device" /> : (
                <Table label="Recent alerts">
                  <thead><tr><Th>Severity</Th><Th>Alert</Th><Th className="text-right">Count</Th><Th>Status</Th><Th>Received</Th></tr></thead>
                  <tbody>{d.recent_alerts.map((a) => (
                    <Tr key={a.id} onClick={() => { window.location.hash = `/alert/${a.id}`; }}>
                      <Td><SeverityBadge severity={a.reported_severity} /></Td>
                      <Td><a href={`#/alert/${a.id}`} className="font-medium hover:text-accent hover:underline">{a.summary}</a> <Mono>{a.rule_id}</Mono></Td>
                      <Td className="tnum text-right">{a.count}</Td>
                      <Td><AlertStatusBadge status={a.status} /></Td>
                      <Td className="text-muted"><span title={shortTime(a.cloud_created_at)}>{relative(a.cloud_created_at)}</span></Td>
                    </Tr>
                  ))}</tbody>
                </Table>
              )}
            </Card>
          </div>
          <div className="space-y-3">
            <Card>
              <CardHeader title="Device" />
              <Facts rows={[
                ["Platform", `${ios ? "iOS" : "macOS"} ${d.os_version ?? ""}`],
                ["Agent", d.agent_version ?? "–"],
                ["Group", groupControl],
                ...(ios ? [["App integrity", <Badge tone={d.integrity_state === "verified" ? "ok" : d.integrity_state ? "warn" : "neutral"}>
                  {d.integrity_state === "verified" ? "verified by Apple" : d.integrity_state === "failed" ? `failed (${(d.integrity_reason ?? "").replace(/_/g, " ")})`
                    : d.integrity_state === "unverified" ? "not verified" : "not assessed"}</Badge>] as [string, React.ReactNode]] : []),
                ["Policy", d.policy_version ?? "none"],
                ["Last heartbeat", <span title={shortTime(d.last_seen_at)}>{relative(d.last_seen_at)}</span>],
                ["Enrolled", shortTime(d.created_at)],
                ["Device ID", <Mono title={d.id}>{d.id.slice(0, 8)}</Mono>],
              ]} />
            </Card>
            <Card>
              <CardHeader title="Coverage" description="What this device reports it's able to monitor" />
              {coverage.length === 0 ? <EmptyState title="No coverage reported yet" /> : (
                <Facts rows={coverage.map(([k, v]) => [COVERAGE_LABELS[k] ?? k, <Badge tone={COVERAGE_TONE[v] ?? "neutral"}>{v.replace(/_/g, " ")}</Badge>])} />
              )}
            </Card>
            {counters.length > 0 && (
              <Card>
                <CardHeader title="Sensor counters" />
                <Facts rows={counters.map(([k, v]) => [k, <span className="tnum">{v}</span>])} />
              </Card>
            )}
          </div>
        </div>
      </Page>
    </>
  );
}
