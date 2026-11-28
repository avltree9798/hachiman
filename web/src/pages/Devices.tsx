import { useState } from "react";
import { ApiError, api } from "../api/client";
import { StatusBadge } from "../components/Badge";
import { Button } from "../components/Button";
import { Card, CardBody, CardHeader } from "../components/Card";
import { IconCopy } from "../components/Icons";
import { Page, PageHeader } from "../components/Layout";
import { EmptyState, ErrorState, Skeleton } from "../components/States";
import { Mono, Table, Td, Th, Tr } from "../components/Table";
import { SelectField } from "../components/Filters";
import { useCursorList } from "../hooks/useCursorList";
import { groupOptions, useGroups } from "../hooks/useGroups";
import { relative, shortTime } from "../lib/format";
import { deviceStatus } from "../lib/status";

const GROUP_PARAM = /^([0-9a-f-]{36}|none)$/;

export function Devices({ isAdmin, initialGroup = "" }: { isAdmin: boolean; initialGroup?: string }) {
  const groups = useGroups();
  const [group, setGroup] = useState(GROUP_PARAM.test(initialGroup) ? initialGroup : "");
  const list = useCursorList((cursor) => api.devices({ cursor, group_id: group || undefined }), [group]);
  const [token, setToken] = useState<{ token: string; expires_at: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const createToken = async () => {
    try { setToken(await api.createEnrolmentToken()); setCopied(false); } catch (e) { setError(e instanceof ApiError ? e.message : "Couldn't create a token."); }
  };
  const [notice, setNotice] = useState<string | null>(null);
  const scanAll = async () => {
    setNotice(null);
    try {
      const r = await api.scanFleet(group && group !== "none" ? group : undefined);
      setNotice(`Scan requested on ${r.sent} iPhone${r.sent === 1 ? "" : "s"}` + (r.failed ? `; ${r.failed} failed (see each device)` : "")
        + (r.skipped_recent ? `; ${r.skipped_recent} skipped (asked less than a minute ago)` : "")
        + (r.over_limit ? ". Only the first 40 were asked; pick a group for the rest." : ".")
        + " Results appear as the phones report.");
    } catch (e) { setError(e instanceof ApiError ? e.message : "Couldn't request scans."); }
  };
  const revoke = async (id: string, label: string) => {
    if (!confirm(`Revoke ${label}? It stops syncing immediately and must be re-enrolled.`)) return;
    try { await api.revokeDevice(id); await list.reload(); } catch { setError("Couldn't revoke the device."); }
  };

  return (
    <>
      <PageHeader title="Devices" description="A device shows as protected only while its last Full Disk Access verification is fresh."
        actions={isAdmin && (
          <span className="flex gap-2">
            <Button onClick={() => void scanAll()}>{group && group !== "none" ? "Scan this group's iPhones" : "Scan all iPhones"}</Button>
            <Button variant="primary" onClick={() => void createToken()}>Enrol a device</Button>
          </span>
        )} />
      <Page>
        <ErrorState error={error ?? list.error} onRetry={list.error ? list.reload : undefined} />
        {notice && <p role="status" className="text-sm">{notice}</p>}
        {token && (
          <Card>
            <CardHeader title="Enrolment token" description={`Single use. Expires ${shortTime(token.expires_at)}. It is shown only once; it isn't stored in plain text.`} />
            <CardBody className="flex flex-wrap items-center gap-2">
              <code className="min-w-0 flex-1 break-all rounded-md bg-subtle px-3 py-2 font-mono text-xs">{token.token}</code>
              <Button onClick={() => void navigator.clipboard?.writeText(token.token).then(() => setCopied(true))}><IconCopy />{copied ? "Copied" : "Copy"}</Button>
            </CardBody>
          </Card>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <SelectField label="Group" value={group} onChange={setGroup} options={groupOptions(groups)} />
        </div>
        <Card>
          {list.loading && list.items.length === 0 ? <Skeleton label="Loading devices" /> : list.items.length === 0 ? (
            <EmptyState title={group ? "No devices in this group" : "No devices enrolled"}>Create an enrolment token, then enter it in the Hachiman app on the Mac or iPhone.</EmptyState>
          ) : (
            <Table label="Devices">
              <thead><tr><Th>Device</Th><Th>Protection</Th><Th className="hidden sm:table-cell">Group</Th><Th className="hidden md:table-cell">Last heartbeat</Th><Th className="hidden lg:table-cell">Versions</Th>{isAdmin && <Th><span className="sr-only">Actions</span></Th>}</tr></thead>
              <tbody>
                {list.items.map((d) => {
                  const v = deviceStatus(d);
                  const name = d.label ?? d.id.slice(0, 8);
                  return (
                    <Tr key={d.id} onClick={() => { window.location.hash = `/device/${d.id}`; }}>
                      <Td><a href={`#/device/${d.id}`} onClick={(e) => e.stopPropagation()} className="font-medium hover:text-accent hover:underline">{name}</a><p className="text-xs text-muted">{d.platform === "ios" ? "iOS" : "macOS"} {d.os_version}</p></Td>
                      <Td><StatusBadge view={v} /><p className="mt-1 max-w-sm text-xs text-muted">{v.detail}</p></Td>
                      <Td className="hidden text-muted sm:table-cell">{d.group?.name ?? "–"}</Td>
                      <Td className="hidden whitespace-nowrap text-muted md:table-cell"><span title={shortTime(d.last_seen_at)}>{relative(d.last_seen_at)}</span></Td>
                      <Td className="hidden lg:table-cell"><Mono>agent {d.agent_version ?? "?"} · policy {d.policy_version ?? "none"}</Mono></Td>
                      {isAdmin && <Td className="text-right">{d.status === "active" && <Button size="sm" variant="danger" onClick={(e) => { e.stopPropagation(); void revoke(d.id, name); }}>Revoke</Button>}</Td>}
                    </Tr>
                  );
                })}
              </tbody>
            </Table>
          )}
        </Card>
      </Page>
    </>
  );
}
