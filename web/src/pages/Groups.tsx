import { useCallback, useEffect, useState, type FormEvent } from "react";
import { ApiError, api } from "../api/client";
import type { ActionName, Group } from "../api/types";
import { ACTION_LABELS } from "../components/ResponseActions";
import { Button } from "../components/Button";
import { Card, CardBody, CardHeader } from "../components/Card";
import { Page, PageHeader } from "../components/Layout";
import { EmptyState, ErrorState, Skeleton } from "../components/States";
import { Table, Td, Th, Tr } from "../components/Table";
import { relative } from "../lib/format";

const input = "h-8 rounded-md border border-line bg-surface px-2.5 text-sm text-ink placeholder:text-muted focus:border-accent";

/** Device groups. Policies and response actions target groups; a device is in at most one. */
export function Groups({ isAdmin }: { isAdmin: boolean }) {
  const [items, setItems] = useState<Group[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState<{ id: string; name: string } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    try { setItems((await api.groups()).items); setError(null); } catch (e) { setError(e instanceof ApiError ? e.message : "Couldn't load groups."); }
  }, []);
  useEffect(() => { void load(); }, [load]);

  const run = async (fn: () => Promise<unknown>, fallback: string) => {
    setBusy(true);
    try { await fn(); await load(); return true; } catch (e) { setError(e instanceof ApiError ? e.message : fallback); return false; } finally { setBusy(false); }
  };
  const create = async (e: FormEvent) => {
    e.preventDefault();
    const n = name.trim();
    if (!n) return;
    const ok = await run(() => api.createGroup(description.trim() ? { name: n, description: description.trim() } : { name: n }), "Couldn't create the group.");
    if (ok) { setName(""); setDescription(""); }
  };
  const rename = async (e: FormEvent) => {
    e.preventDefault();
    if (!editing || !editing.name.trim()) return;
    if (await run(() => api.updateGroup(editing.id, { name: editing.name.trim() }), "Couldn't rename the group.")) setEditing(null);
  };
  const GROUP_ACTIONS: ActionName[] = ["collect_diagnostics", "isolate", "release"];
  const runOnGroup = async (g: Group, action: ActionName) => {
    if (!confirm(`${ACTION_LABELS[action]} on every active Mac in "${g.name}"?`)) return;
    try {
      const r = await api.issueGroupAction(g.id, { action, params: {} });
      setNotice(`Sent to ${r.issued} Mac${r.issued === 1 ? "" : "s"}${r.skipped_unsupported ? ` (${r.skipped_unsupported} iPhone${r.skipped_unsupported === 1 ? "" : "s"} skipped)` : ""}. Results appear on each device's page.`);
    } catch (e) { setError(e instanceof ApiError ? e.message : "Couldn't send the action."); }
  };
  const remove = (g: Group) => {
    const what = g.device_count ? `Its ${g.device_count} device${g.device_count === 1 ? "" : "s"} will become ungrouped.` : "It has no devices.";
    if (confirm(`Delete group "${g.name}"? ${what}`)) void run(() => api.deleteGroup(g.id), "Couldn't delete the group.");
  };

  return (
    <>
      <PageHeader title="Groups" description="Group devices to target policies and response actions. A device belongs to at most one group." />
      <Page>
        <ErrorState error={error} onRetry={items === null ? () => void load() : undefined} />
        {notice && <p role="status" className="rounded-md border border-line bg-surface px-3 py-2 text-sm">{notice}</p>}
        {isAdmin && (
          <Card>
            <CardHeader title="New group" />
            <CardBody>
              <form onSubmit={(e) => void create(e)} className="flex flex-wrap items-end gap-2">
                <label className="flex flex-col gap-1 text-xs text-muted">Group name
                  <input className={input} value={name} maxLength={64} required onChange={(e) => setName(e.target.value)} placeholder="Finance laptops" />
                </label>
                <label className="flex min-w-48 flex-1 flex-col gap-1 text-xs text-muted">Description (optional)
                  <input className={input} value={description} maxLength={256} onChange={(e) => setDescription(e.target.value)} />
                </label>
                <Button variant="primary" type="submit" disabled={busy || !name.trim()}>Create group</Button>
              </form>
            </CardBody>
          </Card>
        )}
        <Card>
          {items === null ? <Skeleton label="Loading groups" /> : items.length === 0 ? (
            <EmptyState title="No groups yet">{isAdmin ? "Create a group, then assign devices to it from each device's page." : "An admin can create groups."}</EmptyState>
          ) : (
            <Table label="Groups">
              <thead><tr><Th>Group</Th><Th className="text-right">Active devices</Th><Th className="hidden md:table-cell">Updated</Th>{isAdmin && <Th><span className="sr-only">Actions</span></Th>}</tr></thead>
              <tbody>
                {items.map((g) => (
                  <Tr key={g.id}>
                    <Td>
                      {editing?.id === g.id ? (
                        <form onSubmit={(e) => void rename(e)} className="flex items-center gap-2">
                          <input aria-label={`New name for ${g.name}`} className={input} value={editing.name} maxLength={64} autoFocus
                            onChange={(e) => setEditing({ id: g.id, name: e.target.value })} />
                          <Button size="sm" type="submit" disabled={busy}>Save</Button>
                          <Button size="sm" variant="ghost" type="button" onClick={() => setEditing(null)}>Cancel</Button>
                        </form>
                      ) : (
                        <>
                          <a href={`#/devices?group=${g.id}`} className="font-medium hover:text-accent hover:underline">{g.name}</a>
                          {g.description && <p className="text-xs text-muted">{g.description}</p>}
                        </>
                      )}
                    </Td>
                    <Td className="tnum text-right">{g.device_count}</Td>
                    <Td className="hidden text-muted md:table-cell">{relative(g.updated_at)}</Td>
                    {isAdmin && (
                      <Td className="whitespace-nowrap text-right">
                        <select aria-label={`Run an action on ${g.name}`} value="" disabled={g.device_count === 0}
                          onChange={(e) => { const v = e.target.value as ActionName; if (v) void runOnGroup(g, v); }}
                          className="select mr-1 h-7 rounded-md border border-line bg-surface pl-2 pr-7 text-xs text-ink focus:border-accent">
                          <option value="">Run on group…</option>
                          {GROUP_ACTIONS.map((a) => <option key={a} value={a}>{ACTION_LABELS[a]}</option>)}
                        </select>
                        <Button size="sm" variant="ghost" aria-label={`Rename ${g.name}`} onClick={() => setEditing({ id: g.id, name: g.name })}>Rename</Button>
                        <Button size="sm" variant="danger" aria-label={`Delete ${g.name}`} onClick={() => remove(g)}>Delete</Button>
                      </Td>
                    )}
                  </Tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
      </Page>
    </>
  );
}
