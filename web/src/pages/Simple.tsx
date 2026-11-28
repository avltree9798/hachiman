import { useEffect, useState } from "react";
import { ApiError, api } from "../api/client";
import type { PolicyRow } from "../api/types";
import { AlertStatusBadge, Badge, SeverityBadge } from "../components/Badge";
import { Button } from "../components/Button";
import { Card, CardHeader } from "../components/Card";
import { Page, PageHeader } from "../components/Layout";
import { EmptyState, ErrorState, Skeleton } from "../components/States";
import { Mono, Table, Td, Th, Tr } from "../components/Table";
import { useCursorList } from "../hooks/useCursorList";
import { relative, shortTime } from "../lib/format";

export function Incidents() {
  const list = useCursorList((cursor) => api.incidents({ cursor }), []);
  return (
    <>
      <PageHeader title="Incidents" description="Alerts grouped by fleet correlation rules. Co-occurrence is not proof of cross-device infection." />
      <Page>
        <ErrorState error={list.error} onRetry={list.reload} />
        {list.loading && list.items.length === 0 ? <Card><Skeleton label="Loading incidents" /></Card> : list.items.length === 0 ? (
          <Card><EmptyState title="No incidents">Incidents appear when the same indicator is seen on several devices.</EmptyState></Card>
        ) : (
          <ul className="space-y-3">
            {list.items.map((i) => (
              <li key={i.id}>
                <Card className="px-4 py-3">
                  <div className="flex flex-wrap items-center gap-2"><SeverityBadge severity={i.severity} /><AlertStatusBadge status={i.status} /><Badge>{i.platforms}</Badge><Mono>{i.correlation_rule_id}</Mono></div>
                  <p className="mt-2 font-medium">{i.summary}</p>
                  <p className="mt-1 text-sm text-muted">{i.explanation}</p>
                  <p className="mt-2 text-xs text-muted">{shortTime(i.first_seen_at)} → {shortTime(i.last_seen_at)}</p>
                </Card>
              </li>
            ))}
          </ul>
        )}
        {list.next && <div className="flex justify-center"><Button onClick={() => void list.more()}>Load more</Button></div>}
      </Page>
    </>
  );
}

/** Root-signed detection content (rule bundles). Signed offline; the console holds no root keys. */
export function ContentHistory() {
  const [rows, setRows] = useState<PolicyRow[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [unconfigured, setUnconfigured] = useState(false);
  const load = () => api.policies().then((p) => { setRows(p.items); setError(null); }).catch((e) => {
    if (e instanceof ApiError && e.code === "policy_channel_not_configured") setUnconfigured(true);
    else setError("Couldn't load detection content history.");
  });
  useEffect(() => { void load(); }, []);
  return (
    <Card>
      <CardHeader title="Detection content" description="Rule bundles, signed offline with the deployment root keys and verified on every device." />
      <ErrorState error={error} onRetry={() => void load()} />
      {unconfigured ? (
        <EmptyState title="Detection content updates aren't set up">Devices use the signed rules they shipped with. Generate deployment root keys to publish updates.</EmptyState>
      ) : !rows ? <Skeleton label="Loading detection content" /> : rows.length === 0 ? <EmptyState title="No content updates published">Devices keep using their bundled, signed rules.</EmptyState> : (
        <Table label="Detection content">
          <thead><tr><Th>Epoch · version</Th><Th>Digest</Th><Th className="hidden md:table-cell">Predecessor</Th><Th>Registered</Th></tr></thead>
          <tbody>{rows.map((r, idx) => (
            <Tr key={`${r.epoch}-${r.version}`}>
              <Td className="tnum font-medium">{r.epoch} · {r.version} {idx === 0 && <Badge tone="ok">active</Badge>}</Td>
              <Td><Mono title={r.digest}>{r.digest.slice(0, 16)}…</Mono></Td>
              <Td className="hidden md:table-cell"><Mono>{r.predecessor_digest ? `${r.predecessor_digest.slice(0, 16)}…` : "genesis"}</Mono></Td>
              <Td className="text-muted"><span title={shortTime(r.created_at)}>{relative(r.created_at)}</span></Td>
            </Tr>
          ))}</tbody>
        </Table>
      )}
    </Card>
  );
}

export function Audit() {
  const list = useCursorList((cursor) => api.audit(cursor), []);
  return (
    <>
      <PageHeader title="Audit log" description="Security-sensitive changes, retained for 90 days." />
      <Page>
        <ErrorState error={list.error} onRetry={list.reload} />
        <Card>
          {list.loading && list.items.length === 0 ? <Skeleton label="Loading audit log" /> : list.items.length === 0 ? <EmptyState title="No audit entries yet" /> : (
            <Table label="Audit log">
              <thead><tr><Th>Time</Th><Th>Actor</Th><Th>Action</Th><Th className="hidden md:table-cell">Target</Th><Th>Outcome</Th></tr></thead>
              <tbody>{list.items.map((a) => (
                <Tr key={a.id}>
                  <Td className="whitespace-nowrap text-muted"><span title={shortTime(a.created_at)}>{relative(a.created_at)}</span></Td>
                  <Td><Mono>{a.actor_type}:{a.actor_id.slice(0, 8)}</Mono></Td>
                  <Td><Mono>{a.action}</Mono>{a.detail && <p className="text-xs text-muted">{a.detail}</p>}</Td>
                  <Td className="hidden md:table-cell"><Mono>{a.target_id?.slice(0, 12) ?? "–"}</Mono></Td>
                  <Td><Badge tone={a.outcome === "success" ? "ok" : "danger"}>{a.outcome}</Badge></Td>
                </Tr>
              ))}</tbody>
            </Table>
          )}
        </Card>
        {list.next && <div className="flex justify-center"><Button onClick={() => void list.more()}>Load more</Button></div>}
      </Page>
    </>
  );
}
