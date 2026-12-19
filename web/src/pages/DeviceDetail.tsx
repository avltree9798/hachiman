import { useCallback, useEffect, useState, type ReactNode } from "react";
import { ApiError, api } from "../api/client";
import type { DeviceDetailData } from "../api/types";
import { AlertStatusBadge, Badge, SeverityBadge, StatusBadge, type Tone } from "../components/Badge";
import { Button } from "../components/Button";
import { Card, CardHeader } from "../components/Card";
import { Facts } from "../components/Facts";
import { IconArrowLeft } from "../components/Icons";
import { Page, PageHeader } from "../components/Layout";
import { LiveShell } from "../components/LiveShell";
import { Menu } from "../components/Menu";
import { ResponseActions } from "../components/ResponseActions";
import { ErrorState, Skeleton } from "../components/States";
import { Mono } from "../components/Table";
import { TabPanel, Tabs } from "../components/Tabs";
import { DeviceVulnerabilitiesCard } from "../components/Vulnerabilities";
import { useGroups } from "../hooks/useGroups";
import { COVERAGE_LABELS, POSTURE_FACTS, findingsFromPosture } from "../lib/findings";
import { relative, shortTime } from "../lib/format";
import { pushResultText } from "../lib/scan";
import { deviceStatus, reasonText } from "../lib/status";

const RISK: Record<string, [string, Tone]> = {
  critical: ["Critical risk", "danger"], high: ["High risk", "danger"], medium: ["Medium risk", "warn"],
  low: ["Low risk", "accent"], no_issues_found: ["No issues found", "ok"],
};
type Finding = ReturnType<typeof findingsFromPosture>[number];
const COVERAGE_TONE: Record<string, Tone> = { on: "ok", active: "ok", off: "warn", unavailable: "warn", user_configured: "accent" };

/** One line of quiet text for a card with nothing to show (instead of a tall empty state). */
function Quiet({ children }: { children: ReactNode }) {
  return <p role="status" className="px-4 py-3 text-sm text-muted">{children}</p>;
}

/** A collapsed section inside a card ("All checks", "Sensor counters"). Its content stays in the page for search. */
function More({ summary, children }: { summary: string; children: ReactNode }) {
  return (
    <details className="group border-t border-line">
      <summary className="flex cursor-pointer list-none items-center justify-between px-4 py-2 text-xs font-medium text-muted hover:text-ink">
        {summary}
        <svg aria-hidden viewBox="0 0 20 20" className="h-3.5 w-3.5 transition-transform group-open:rotate-180" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="m6 8 4 4 4-4" /></svg>
      </summary>
      {children}
    </details>
  );
}

function FindingList({ findings, testId }: { findings: Finding[]; testId: string }) {
  return (
    <ul className="divide-y divide-line">
      {findings.map((f) => (
        <li key={f.id} className="px-4 py-3">
          <div className="flex items-center justify-between gap-3">
            <p className="font-medium" data-testid={testId}>{f.title}</p>
            <SeverityBadge severity={f.severity} />
          </div>
          {f.remediation && <p className="mt-1 text-sm text-muted">{f.remediation}</p>}
        </li>
      ))}
    </ul>
  );
}

function RecentAlerts({ alerts }: { alerts: DeviceDetailData["recent_alerts"] }) {
  return (
    <Card>
      <CardHeader title="Recent alerts" actions={alerts.length > 0 && <span className="tnum text-xs text-muted">{alerts.length}</span>} />
      {alerts.length === 0 ? <Quiet>No alerts from this device.</Quiet> : (
        <ul className="divide-y divide-line">
          {alerts.map((a) => (
            <li key={a.id}>
              <a href={`#/alert/${a.id}`} className="flex items-center gap-3 px-4 py-2.5 hover:bg-subtle">
                <SeverityBadge severity={a.reported_severity} />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-sm font-medium">{a.summary}</span>
                  <span className="block truncate text-xs text-muted">
                    <Mono>{a.rule_id}</Mono>{a.count > 1 && <> · <span className="tnum">{a.count}×</span></>} · <span title={shortTime(a.cloud_created_at)}>{relative(a.cloud_created_at)}</span>
                  </span>
                </span>
                <AlertStatusBadge status={a.status} />
              </a>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

export function DeviceDetail({ id, isAdmin }: { id: string; isAdmin: boolean }) {
  const [d, setD] = useState<DeviceDetailData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [scanNote, setScanNote] = useState<string | null>(null);
  const [tab, setTabState] = useState(() => new URLSearchParams(window.location.hash.split("?")[1] ?? "").get("tab") ?? "summary");
  /** Keep the open tab in the address (#/device/<id>?tab=response) so it can be shared, without adding history entries. */
  const setTab = (t: string) => {
    setTabState(t);
    history.replaceState(null, "", `#/device/${id}${t === "summary" ? "" : `?tab=${t}`}`);
  };
  const load = useCallback(async () => {
    try { setD(await api.device(id)); setError(null); } catch (e) { setError(e instanceof ApiError ? e.message : "Couldn't load this device."); }
  }, [id]);
  useEffect(() => { void load(); }, [load]);
  const groups = useGroups();

  const back = <a href="#/devices" className="mb-2 inline-flex items-center gap-1 text-xs text-muted hover:text-ink"><IconArrowLeft />All devices</a>;
  if (!d) return <><PageHeader title="Device" back={back} /><Page><ErrorState error={error} onRetry={() => void load()} />{!error && <Card><Skeleton label="Loading device" /></Card>}</Page></>;

  const ios = d.platform === "ios";
  const active = d.status === "active";
  const view = deviceStatus(d);
  const findings = findingsFromPosture(d.posture);
  const risk = typeof d.posture?.risk_level === "string" ? RISK[d.posture.risk_level] : undefined;
  const coverage = Object.entries(d.coverage?.coverage ?? {});
  const counters = Object.entries(d.coverage?.counters ?? {});
  const reasons = ios ? null : reasonText(d.protection_reason);
  const moveTo = async (groupId: string) => {
    try { await api.assignGroup(d.id, groupId || null); await load(); } catch (e) { setError(e instanceof ApiError ? e.message : "Couldn't change the group."); }
  };
  const groupControl = isAdmin && active ? (
    <select aria-label="Group" value={d.group?.id ?? ""} onChange={(e) => void moveTo(e.target.value)}
      className="select h-7 max-w-40 rounded-md border border-line bg-surface pl-2 pr-7 text-sm text-ink focus:border-accent">
      <option value="">Ungrouped</option>
      {groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
    </select>
  ) : (d.group?.name ?? "Ungrouped");
  const scanNow = async () => {
    setScanNote(null);
    try { const out = await api.scanDevice(d.id); setScanNote(pushResultText(out.result)); await load(); }
    catch (e) { setScanNote(e instanceof ApiError ? e.message : "Couldn't request a scan."); }
  };
  const revoke = async () => {
    if (!confirm("Revoke this device? It stops reporting immediately and must be re-enrolled.")) return;
    try { await api.revokeDevice(d.id); await load(); } catch { setError("Couldn't revoke the device."); }
  };

  const subtitle = (
    <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1">
      <StatusBadge view={view} />
      <span className="text-xs text-muted">{ios ? "iOS" : "macOS"} {d.os_version ?? ""}</span>
      <span aria-hidden className="text-xs text-muted">·</span>
      <span className="text-xs text-muted">{d.group?.name ?? "Ungrouped"}</span>
      <span aria-hidden className="text-xs text-muted">·</span>
      <span className="text-xs text-muted" title={shortTime(d.last_seen_at)}>seen {relative(d.last_seen_at)}</span>
    </span>
  );
  const headerActions = isAdmin && active && (
    <>
      {ios && <Button onClick={() => void scanNow()} disabled={!d.push?.registered}
        title={d.push?.registered ? "Ask the iPhone to run its checks now" : "This iPhone hasn't registered for pushes yet. Open the app once."}>Scan now</Button>}
      <Menu label="Device actions" trigger="More" items={[{ label: "Revoke device…", danger: true, onSelect: () => void revoke() }]} />
    </>
  );

  const integrity = (
    <Badge tone={d.integrity_state === "verified" ? "ok" : d.integrity_state ? "warn" : "neutral"}>
      {d.integrity_state === "verified" ? "verified by Apple" : d.integrity_state === "failed" ? `failed (${(d.integrity_reason ?? "").replace(/_/g, " ")})`
        : d.integrity_state === "unverified" ? "not verified" : "not assessed"}
    </Badge>
  );
  const fda = (
    <span title={`Verified ${shortTime(d.fda_reported_verified_at)} (device clock) · valid until ${shortTime(d.fda_valid_until)}`}>
      <Badge tone={d.fda_state === "granted" ? "ok" : "warn"}>{d.fda_state ?? "unknown"}</Badge>
    </span>
  );
  const details = (
    <aside className="space-y-4">
      <Card>
        <CardHeader title="Details" />
        <Facts rows={[
          ...(ios ? [["App integrity", integrity] as [string, ReactNode]] : [["Full Disk Access", fda] as [string, ReactNode]]),
          ["Agent", d.agent_version ?? "–"],
          ["Group", groupControl],
          ["Policy", d.policy_version ?? "none"],
          ["Last heartbeat", <span title={shortTime(d.last_seen_at)}>{relative(d.last_seen_at)}</span>],
          ["Enrolled", shortTime(d.created_at)],
          ["Device ID", <Mono title={d.id}>{d.id.slice(0, 8)}</Mono>],
        ]} />
      </Card>
      <Card>
        <CardHeader title="Coverage" />
        {coverage.length === 0 ? <Quiet>Nothing reported yet.</Quiet> : (
          <Facts rows={coverage.map(([k, v]) => [COVERAGE_LABELS[k] ?? k, <Badge tone={COVERAGE_TONE[v] ?? "neutral"}>{v.replace(/_/g, " ")}</Badge>])} />
        )}
        {counters.length > 0 && (
          <More summary="Sensor counters">
            <Facts rows={counters.map(([k, v]) => [k, <span className="tnum">{v}</span>])} />
          </More>
        )}
      </Card>
    </aside>
  );

  const posture = d.posture && (
    <Card>
      <CardHeader title="Security posture" actions={risk && <Badge tone={risk[1]}>{risk[0]}</Badge>} />
      {findings.length === 0 ? <Quiet>No posture issues. Checked every 6 hours.</Quiet> : <FindingList findings={findings} testId="posture-title" />}
      <More summary="All checks">
        <Facts rows={Object.entries(POSTURE_FACTS).filter(([k]) => d.posture?.[k] !== undefined)
          .map(([k, label]) => [label, <span className="tnum">{String(d.posture?.[k])}</span>])} />
      </More>
    </Card>
  );

  const summary = <><RecentAlerts alerts={d.recent_alerts} />{posture}<DeviceVulnerabilitiesCard deviceId={d.id} /></>;
  const tabs = [
    { id: "summary", label: "Summary" },
    ...(active ? [{ id: "response", label: "Response" }] : []),
    ...(active && isAdmin ? [{ id: "shell", label: "Live shell" }] : []),
  ];

  const current = tabs.some((t) => t.id === tab) ? tab : "summary";

  return (
    <>
      <PageHeader back={back} title={d.label ?? `${ios ? "iPhone" : "Mac"} ${d.id.slice(0, 8)}`} description={subtitle} actions={headerActions} />
      <Page>
        <ErrorState error={error} />
        {view.tone !== "ok" && (
          <p className={`rounded-md border px-3 py-2 text-sm ${view.tone === "warn" ? "border-warn/30 bg-warn/5" : "border-line bg-subtle"}`}>
            {view.detail}{reasons && <span className="text-muted"> · {reasons}</span>}
          </p>
        )}
        {ios && (scanNote || d.push?.last_sent_at) && (
          <p role="status" className="text-xs text-muted" title={scanNote ?? pushResultText(d.push?.last_result)}>
            {scanNote ?? `Last scan request ${relative(d.push?.last_sent_at)}: ${pushResultText(d.push?.last_result).split(". ")[0]!.replace(/\.?$/, ".")}`}
          </p>
        )}
        <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_20rem]">
          <div className="min-w-0 space-y-4">
            {ios ? (
              <>
                <Card>
                  <CardHeader title="Threat findings" actions={risk && <Badge tone={risk[1]}>{risk[0]}</Badge>} />
                  {findings.length === 0
                    ? <Quiet>No findings in the last scan. The supported checks passed, which isn't a guarantee the device is uncompromised.</Quiet>
                    : <FindingList findings={findings} testId="finding-title" />}
                </Card>
                <RecentAlerts alerts={d.recent_alerts} />
              </>
            ) : (
              <>
                {tabs.length > 1 && <Tabs label="Device sections" items={tabs} value={current} onChange={setTab} />}
                {tabs.length === 1 ? <div className="space-y-4">{summary}</div> : current === "summary" ? (
                  <TabPanel id="summary">{summary}</TabPanel>
                ) : current === "response" ? (
                  <TabPanel id="response"><ResponseActions deviceId={d.id} isAdmin={isAdmin} /></TabPanel>
                ) : (
                  <TabPanel id="shell"><LiveShell deviceId={d.id} /></TabPanel>
                )}
              </>
            )}
          </div>
          {details}
        </div>
      </Page>
    </>
  );
}
