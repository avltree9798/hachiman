import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { DeviceVulnerabilities } from "../api/types";
import { Badge } from "./Badge";
import { Card, CardHeader } from "./Card";
import { relative } from "../lib/format";

const nvd = (id: string) => `https:${"//"}nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`;

export function CveList({ cves }: { cves: { id: string; name: string; due: string }[] }) {
  return (
    <ul className="mt-1 space-y-0.5 text-xs">
      {cves.slice(0, 20).map((c) => (
        <li key={c.id}><a className="font-mono underline" href={nvd(c.id)} target="_blank" rel="noreferrer noopener">{c.id}</a> <span className="text-muted">{c.name}</span></li>
      ))}
      {cves.length > 20 && <li className="text-muted">and {cves.length - 20} more</li>}
    </ul>
  );
}

/** macOS and common apps on one Mac, checked against CISA's Known Exploited Vulnerabilities (via NVD). */
export function DeviceVulnerabilitiesCard({ deviceId }: { deviceId: string }) {
  const [data, setData] = useState<DeviceVulnerabilities | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let live = true;
    api.deviceVulnerabilities(deviceId).then((d) => { if (live) { if (Array.isArray(d?.items)) setData(d); else setFailed(true); } })
      .catch(() => { if (live) setFailed(true); });
    return () => { live = false; };
  }, [deviceId]);
  if (failed) return null;
  const row = (i: DeviceVulnerabilities["items"][number]) => (
    <li key={i.cpe} className="px-4 py-2 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span><span className="font-medium">{i.product}</span> <span className="text-muted">{i.version}</span></span>
        {i.cves === null ? <span className="text-xs text-muted">Not checked yet</span>
          : i.error ? <span className="text-xs text-muted">Lookup failed; retrying</span>
          : i.cves.length === 0 ? <span className="text-xs text-muted">No known-exploited issues</span>
          : <Badge tone="danger">{i.cves.length} exploited CVE{i.cves.length === 1 ? "" : "s"}: update</Badge>}
      </div>
      {i.cves && i.cves.length > 0 && <CveList cves={i.cves} />}
    </li>
  );
  const affected = data?.items.filter((i) => (i.cves?.length ?? 0) > 0) ?? [];
  const rest = data?.items.filter((i) => (i.cves?.length ?? 0) === 0) ?? [];
  return (
    <Card>
      <CardHeader title="Known-exploited vulnerabilities"
        actions={data && (data.exposed > 0 ? <Badge tone="danger">{data.exposed} affected</Badge> : <Badge tone="ok">None known</Badge>)} />
      {!data ? <p className="px-4 py-3 text-sm text-muted">Loading…</p> : (
        <>
          {affected.length > 0 ? <ul className="divide-y divide-line">{affected.map(row)}</ul> : (
            <p className="px-4 py-3 text-sm text-muted">
              {data.inventory_at ? `None of the ${data.items.length} checked items are on CISA's list of vulnerabilities attacked in the wild.` : "Checked daily once this Mac has sent its app list."}
            </p>
          )}
          {rest.length > 0 && (
            <details className="group border-t border-line">
              <summary className="cursor-pointer list-none px-4 py-2 text-xs font-medium text-muted hover:text-ink">
                {affected.length > 0 ? `${rest.length} other items checked` : `Show the ${rest.length} items checked`}
                {data.inventory_at && <span className="font-normal"> · app list from {relative(data.inventory_at)}</span>}
              </summary>
              <ul className="divide-y divide-line border-t border-line">{rest.map(row)}</ul>
            </details>
          )}
        </>
      )}
    </Card>
  );
}
