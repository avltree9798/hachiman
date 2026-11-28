import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { RelatedAlerts } from "../api/types";
import { SeverityBadge } from "./Badge";
import { Card, CardHeader } from "./Card";
import { relative, shortTime } from "../lib/format";

type Proc = { executable_path?: string; signing_id?: string; team_id?: string; signature_status?: string; is_platform_binary?: boolean };

function who(p: Proc) {
  if (p.is_platform_binary) return "Apple";
  if (p.team_id) return p.team_id;
  return p.signature_status && p.signature_status !== "valid" ? p.signature_status : null;
}

/** The process that triggered the alert and the processes that started it, nearest parent first. */
export function ProcessChain({ evidence }: { evidence: unknown }) {
  const e = (evidence ?? {}) as { process?: Proc; lineage?: Proc[] };
  const chain = [...(e.process ? [e.process] : []), ...(Array.isArray(e.lineage) ? e.lineage : [])];
  if (chain.length < 2) return null;
  return (
    <Card>
      <CardHeader title="Process chain" description="The process that triggered this alert, then what started it. Paths are redacted the same way as in the evidence." />
      <ol className="px-4 py-3 text-sm">
        {chain.map((p, i) => (
          <li key={i} className="flex gap-2" style={{ paddingLeft: `${Math.min(i, 6) * 1}rem` }}>
            <span aria-hidden className="text-muted">{i === 0 ? "●" : "↳"}</span>
            <span className="min-w-0">
              <span className="font-mono break-all">{p.executable_path ?? "?"}</span>
              <span className="text-xs text-muted">{[p.signing_id, who(p)].filter(Boolean).join(" · ") ? ` ${[p.signing_id, who(p)].filter(Boolean).join(" · ")}` : ""}</span>
              {i === 0 && <span className="text-xs text-muted"> (alerted)</span>}
            </span>
          </li>
        ))}
      </ol>
    </Card>
  );
}

/** The same device's alerts around this one, and other devices with the same executable or indicator. */
export function RelatedAlerts({ alertId }: { alertId: string }) {
  const [data, setData] = useState<RelatedAlerts | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let live = true;
    api.relatedAlerts(alertId).then((d) => {
      if (!live) return;
      // A malformed answer hides the panels rather than breaking the alert page.
      if (Array.isArray(d?.timeline) && Array.isArray(d?.other_devices)) setData(d); else setFailed(true);
    }).catch(() => { if (live) setFailed(true); });
    return () => { live = false; };
  }, [alertId]);
  if (failed) return null;
  return (
    <>
      <Card>
        <CardHeader title="Timeline on this device" description="Alerts from the same device within a day either side." />
        {!data ? <p className="px-4 py-3 text-sm text-muted">Loading…</p> : (
          <ol className="divide-y divide-line">
            {data.timeline.map((a) => (
              <li key={a.id} className={`flex flex-wrap items-center justify-between gap-2 px-4 py-2 text-sm ${a.id === alertId ? "bg-subtle" : ""}`}>
                <a href={`#/alert/${a.id}`} className="min-w-0 hover:underline">
                  <span className="font-mono text-xs text-muted">{a.rule_id}</span> {a.summary}{a.id === alertId ? " (this alert)" : ""}
                </a>
                <span className="flex items-center gap-2 text-xs text-muted"><SeverityBadge severity={a.reported_severity} /><span title={shortTime(a.cloud_created_at)}>{relative(a.cloud_created_at)}</span></span>
              </li>
            ))}
          </ol>
        )}
      </Card>
      {data && data.other_devices.length > 0 && (
        <Card>
          <CardHeader title={`Seen on ${data.devices_affected} other device${data.devices_affected === 1 ? "" : "s"}`}
            description="Alerts in the last 30 days for the same executable or indicator." />
          <ul className="divide-y divide-line">
            {data.other_devices.map((a) => (
              <li key={a.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2 text-sm">
                <a href={`#/alert/${a.id}`} className="hover:underline">{a.device_label ?? a.device_id.slice(0, 8)} <span className="font-mono text-xs text-muted">{a.rule_id}</span></a>
                <span className="text-xs text-muted">{relative(a.cloud_created_at)}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}
    </>
  );
}
