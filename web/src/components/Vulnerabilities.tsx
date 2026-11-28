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
  return (
    <Card>
      <CardHeader title="Known-exploited vulnerabilities"
        description={data?.inventory_at ? `macOS and common apps, from the app list of ${relative(data.inventory_at)}. Each is checked against CISA's list of vulnerabilities attacked in the wild.` : "Checked daily once this Mac has sent its app list."}
        actions={data && (data.exposed > 0 ? <Badge tone="danger">{data.exposed} affected</Badge> : <Badge tone="ok">None known</Badge>)} />
      {!data ? <p className="px-4 py-3 text-sm text-muted">Loading…</p> : (
        <ul className="divide-y divide-line">
          {data.items.map((i) => (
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
          ))}
        </ul>
      )}
    </Card>
  );
}
