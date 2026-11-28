import { useEffect, useState } from "react";
import { ApiError, api } from "../api/client";
import type { FleetVulnerability } from "../api/types";
import { Badge } from "../components/Badge";
import { Card, CardHeader } from "../components/Card";
import { Page, PageHeader } from "../components/Layout";
import { EmptyState, ErrorState } from "../components/States";
import { CveList } from "../components/Vulnerabilities";

/** Product versions in the fleet with vulnerabilities known to be exploited, most widespread first. */
export function Vulnerabilities() {
  const [items, setItems] = useState<FleetVulnerability[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    api.fleetVulnerabilities().then((d) => setItems(d.items)).catch((e) => setError(e instanceof ApiError ? e.message : "Couldn't load vulnerabilities."));
  }, []);
  return (
    <>
      <PageHeader title="Vulnerabilities" description="macOS and widely used Mac apps, checked daily against CISA's Known Exploited Vulnerabilities list (via NVD). Updating removes the exposure." />
      <Page>
        <ErrorState error={error} />
        <Card>
          <CardHeader title="Exposed versions" />
          {!items ? <p className="px-4 py-3 text-sm text-muted">Loading…</p> : items.length === 0 ? (
            <EmptyState title="No known-exploited vulnerabilities found">Macs are checked once they've sent their daily app list.</EmptyState>
          ) : (
            <ul className="divide-y divide-line">
              {items.map((v) => (
                <li key={v.cpe} className="px-4 py-3 text-sm">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span><span className="font-medium">{v.product}</span> <span className="text-muted">{v.version}</span></span>
                    <span className="flex items-center gap-2">
                      <Badge tone="danger">{v.cves.length} exploited CVE{v.cves.length === 1 ? "" : "s"}</Badge>
                      <span className="text-xs text-muted">{v.device_count} Mac{v.device_count === 1 ? "" : "s"}</span>
                    </span>
                  </div>
                  <CveList cves={v.cves} />
                  <p className="mt-1 text-xs">{v.device_ids.slice(0, 10).map((d, i) => <span key={d}>{i > 0 && ", "}<a className="underline" href={`#/device/${d}`}>{d.slice(0, 8)}</a></span>)}</p>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </Page>
    </>
  );
}
