import { useState } from "react";
import { api } from "../api/client";
import { AlertStatusBadge, SeverityBadge } from "../components/Badge";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { Segmented, SelectField } from "../components/Filters";
import { Page, PageHeader } from "../components/Layout";
import { EmptyState, ErrorState, Skeleton } from "../components/States";
import { Mono, Table, Td, Th, Tr } from "../components/Table";
import { useCursorList } from "../hooks/useCursorList";
import { groupOptions, useGroups } from "../hooks/useGroups";
import { relative, shortTime } from "../lib/format";

type StatusFilter = "open" | "acknowledged" | "resolved" | "false_positive" | "";

export function Alerts({ onOpen }: { onOpen: (id: string) => void }) {
  const [status, setStatus] = useState<StatusFilter>("open");
  const [severity, setSeverity] = useState("");
  const [platform, setPlatform] = useState("");
  const [group, setGroup] = useState("");
  const groups = useGroups();
  const list = useCursorList((cursor) => api.alerts({ status, severity, platform, group_id: group || undefined, cursor }), [status, severity, platform, group]);
  return (
    <>
      <PageHeader title="Alerts" description="Redacted alert snapshots from enrolled devices. Cloud status is independent of each device's local status." />
      <Page>
        <div className="flex flex-wrap items-center gap-3">
          <Segmented label="Status" value={status} onChange={setStatus} options={[
            { value: "open", label: "Open" }, { value: "acknowledged", label: "Acknowledged" }, { value: "resolved", label: "Resolved" },
            { value: "false_positive", label: "False positive" }, { value: "", label: "All" }]} />
          <SelectField label="Severity" value={severity} onChange={setSeverity} options={[{ value: "", label: "Any" },
            ...["critical", "high", "medium", "low", "informational"].map((s) => ({ value: s, label: s }))]} />
          <SelectField label="Platform" value={platform} onChange={setPlatform} options={[{ value: "", label: "Any" }, { value: "macos", label: "macOS" }, { value: "ios", label: "iOS" }]} />
          <SelectField label="Group" value={group} onChange={setGroup} options={groupOptions(groups)} />
        </div>
        <ErrorState error={list.error} onRetry={list.reload} />
        <Card>
          {list.loading && list.items.length === 0 ? <Skeleton label="Loading alerts" /> : list.items.length === 0 ? (
            <EmptyState title="No alerts match these filters">Alerts appear here once enrolled devices upload them.</EmptyState>
          ) : (
            <Table label="Alerts">
              <thead><tr><Th>Severity</Th><Th>Alert</Th><Th className="hidden md:table-cell">Rule</Th><Th className="text-right">Count</Th><Th>Status</Th><Th className="hidden lg:table-cell">Received</Th></tr></thead>
              <tbody>
                {list.items.map((a) => (
                  <Tr key={a.id} onClick={() => onOpen(a.id)}>
                    <Td><SeverityBadge severity={a.reported_severity} /></Td>
                    <Td className="max-w-md">
                      <a href={`#/alert/${a.id}`} onClick={(e) => e.stopPropagation()} className="block truncate font-medium hover:text-accent hover:underline">{a.summary}</a>
                      <span className="text-xs text-muted">{a.platform === "ios" ? "iOS" : "macOS"} · confidence {a.confidence}</span>
                    </Td>
                    <Td className="hidden md:table-cell"><Mono>{a.rule_id}</Mono></Td>
                    <Td className="tnum text-right">{a.count}</Td>
                    <Td><AlertStatusBadge status={a.status} /></Td>
                    <Td className="hidden whitespace-nowrap text-muted lg:table-cell"><span title={shortTime(a.cloud_created_at)}>{relative(a.cloud_created_at)}</span></Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
        {list.next && <div className="flex justify-center"><Button onClick={() => void list.more()} disabled={list.loading}>Load more</Button></div>}
      </Page>
    </>
  );
}
