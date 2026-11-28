import { useState } from "react";
import { api } from "../api/client";
import type { Overview as OverviewData } from "../api/types";
import { severityColor, severityFill } from "../components/Badge";
import { Button } from "../components/Button";
import { Card, CardBody, CardHeader, Stat } from "../components/Card";
import { IconRefresh } from "../components/Icons";
import { Page, PageHeader } from "../components/Layout";
import { ErrorState, Skeleton } from "../components/States";
import { usePolling } from "../hooks/usePolling";
import { relative } from "../lib/format";

const SEVERITIES = ["critical", "high", "medium", "low", "informational"] as const;

export function Overview() {
  const [data, setData] = useState<OverviewData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loadedAt, setLoadedAt] = useState<number | null>(null);
  const load = async () => {
    try { setData(await api.overview()); setLoadedAt(Date.now()); setError(null); }
    catch (e) { setError("Overview unavailable. Showing the last loaded data."); throw e; }
  };
  usePolling(load);

  return (
    <>
      <PageHeader title="Overview" description="Fleet alerts and device health. Detection only; full evidence stays on each device."
        actions={<>
          {loadedAt && <span className="text-xs text-muted">Updated {relative(new Date(loadedAt).toISOString())}</span>}
          <Button variant="secondary" size="sm" onClick={() => void load().catch(() => undefined)}><IconRefresh />Refresh</Button>
        </>} />
      <Page>
        <ErrorState error={error} />
        {!data ? <Card><Skeleton rows={6} label="Loading overview" /></Card> : <OverviewBody data={data} />}
      </Page>
    </>
  );
}

function OverviewBody({ data }: { data: OverviewData }) {
  const d = data.devices;
  const fleet = d.live + d.stale;
  return (
    <>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat label="New alerts today" value={data.today.label} hint={`UTC ${data.today.day}${data.today.exact ? "" : " · lower bound"}`} />
        <Stat label="Unresolved" value={data.unresolved.label} hint={data.unresolved.exact ? "Open or acknowledged" : "Lower bound: more exist"}
          tone={data.unresolved.count > 0 ? "warn" : undefined} />
        <Stat label="Protection verified" value={`${d.current_protected}/${fleet}`} hint="Fresh Full Disk Access evidence" tone={d.current_protected < fleet ? "warn" : "ok"} />
        <Stat label="Stale or silent" value={d.stale} hint={`${d.current_unknown} with unknown current status`} tone={d.stale > 0 ? "danger" : undefined} />
      </div>
      <div className="grid gap-3 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader title="Alerts per day" description="Last 29 closed UTC days, by originally reported severity" />
          <CardBody><History data={data} /></CardBody>
        </Card>
        <Card>
          <CardHeader title="Today by severity" />
          <CardBody>
            <SeverityBreakdown counts={data.today.by_severity} total={data.today.count} />
            <div className="mt-4 grid grid-cols-2 gap-2 border-t border-line pt-3 text-sm">
              <div><p className="text-xs text-muted">macOS</p><p className="tnum font-medium">{data.today.by_platform.macos ?? 0}</p></div>
              <div><p className="text-xs text-muted">iOS</p><p className="tnum font-medium">{data.today.by_platform.ios ?? 0}</p></div>
            </div>
          </CardBody>
        </Card>
      </div>
    </>
  );
}

function SeverityBreakdown({ counts, total }: { counts: Record<string, number>; total: number }) {
  return (
    <div>
      <div className="flex h-2 overflow-hidden rounded-full bg-subtle" aria-hidden="true">
        {SEVERITIES.map((s) => (counts[s] ? <div key={s} className={severityColor[s]} style={{ width: `${(counts[s]! / Math.max(1, total)) * 100}%` }} /> : null))}
      </div>
      <dl className="mt-4 space-y-2">
        {SEVERITIES.map((s) => (
          <div key={s} className="flex items-center justify-between text-sm">
            <dt className="flex items-center gap-2 capitalize text-muted"><span aria-hidden="true" className={`h-2 w-2 rounded-sm ${severityColor[s]}`} />{s === "informational" ? "info" : s}</dt>
            <dd className="tnum font-medium">{counts[s] ?? 0}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

function History({ data }: { data: OverviewData }) {
  const days = data.history.map((h) => {
    const by: Record<string, number> = {};
    for (const c of h.counts ?? []) by[c.severity] = (by[c.severity] ?? 0) + c.count;
    return { day: h.day, pending: h.state === "pending", by, total: Object.values(by).reduce((a, b) => a + b, 0) };
  });
  const max = Math.max(1, ...days.map((d) => d.total));
  const H = 120;
  const W = days.length * 14;
  return (
    <div>
      <svg role="img" aria-labelledby="hist-t hist-d" viewBox={`0 0 ${W} ${H + 16}`} className="h-44 w-full" preserveAspectRatio="none">
        <title id="hist-t">Alerts per closed UTC day</title>
        <desc id="hist-d">{days.map((d) => `${d.day}: ${d.pending ? "pending" : d.total}`).join("; ")}</desc>
        {[0.5, 1].map((f) => <line key={f} x1="0" x2={W} y1={H - H * f} y2={H - H * f} stroke="rgb(var(--line))" strokeDasharray="2 3" />)}
        <line x1="0" x2={W} y1={H} y2={H} stroke="rgb(var(--line))" />
        {days.map((d, i) => {
          let y = H;
          if (d.pending) return <rect key={d.day} x={i * 14 + 2} width="10" y={H - 4} height="4" rx="1" fill="rgb(var(--line))"><title>{d.day}: pending</title></rect>;
          return (
            <g key={d.day}>
              <title>{`${d.day}: ${d.total} alert(s)`}</title>
              {[...SEVERITIES].reverse().map((s) => {
                const n = d.by[s] ?? 0;
                if (!n) return null;
                const h = (n / max) * (H - 6);
                y -= h;
                return <rect key={s} x={i * 14 + 2} width="10" y={y} height={h} className={severityFill[s]} />;
              })}
            </g>
          );
        })}
      </svg>
      <div className="mt-1 flex justify-between text-2xs text-muted tnum"><span>{days[0]?.day}</span><span>max {max}/day</span><span>{days[days.length - 1]?.day}</span></div>
      <details className="mt-3 text-xs">
        <summary className="cursor-pointer text-muted hover:text-ink">Show as table</summary>
        <table className="mt-2 w-full tnum"><thead><tr className="text-left text-muted"><th className="py-1 font-medium">Day (UTC)</th><th className="py-1 font-medium">Alerts</th></tr></thead>
          <tbody>{days.map((d) => <tr key={d.day} className="border-t border-line"><td className="py-1">{d.day}</td><td className="py-1">{d.pending ? "pending" : d.total}</td></tr>)}</tbody>
        </table>
      </details>
      <p className="mt-2 text-2xs text-muted">{data.history_basis}. Grey markers are days still being computed.</p>
    </div>
  );
}
