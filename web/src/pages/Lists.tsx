import { useCallback, useEffect, useState, type ChangeEvent } from "react";
import { ApiError, api } from "../api/client";
import type { ContentListsOverview } from "../api/types";
import { Badge } from "../components/Badge";
import { AgentUpdates } from "../components/AgentUpdates";
import { Button } from "../components/Button";
import { Card, CardBody, CardHeader } from "../components/Card";
import { Page, PageHeader } from "../components/Layout";
import { EmptyState, ErrorState } from "../components/States";
import { checkAdList, chunks, toBase64, type ListCheck } from "../lib/adlist";
import { relative } from "../lib/format";

function readFile(file: File): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(new Uint8Array(r.result as ArrayBuffer));
    r.onerror = () => reject(r.error);
    r.readAsArrayBuffer(file);
  });
}

type Picked = { name: string; bytes: Uint8Array; check: ListCheck };

/** Lists the console publishes to phones: ad-blocking rules (uploaded here) and
 * malicious domains (collected from abuse.ch automatically). Both are signed. */
/** What devices download from this console: ad list, threat feeds, Mac agent releases. Shown as a Settings tab. */
export function DeviceContent() {
  const [data, setData] = useState<ContentListsOverview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [picked, setPicked] = useState<Picked | null>(null);
  const [progress, setProgress] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [malware, setMalware] = useState<{ hash_count: number; last_success_at: string | null; last_error: string | null; configured: boolean } | null>(null);

  const load = useCallback(async () => {
    try { setData(await api.contentLists()); } catch (e) { setError(e instanceof ApiError ? e.message : "Couldn't load lists."); }
    try { setMalware(await api.malwareStatus()); } catch { setMalware(null); }
  }, []);
  useEffect(() => { void load(); }, [load]);

  const pick = async (e: ChangeEvent<HTMLInputElement>) => {
    setNotice(null);
    const file = e.target.files?.[0];
    if (!file) return setPicked(null);
    const bytes = await readFile(file);
    setPicked({ name: file.name, bytes, check: checkAdList(new TextDecoder().decode(bytes), bytes.length) });
  };

  const publish = async () => {
    if (!picked || !picked.check.ok) return;
    setError(null);
    const parts = chunks(picked.bytes);
    try {
      const draft = await api.createContentList({ size: picked.bytes.length, chunk_count: parts.length, rule_count: picked.check.rules });
      for (const [i, part] of parts.entries()) {
        setProgress(`Uploading ${i + 1} of ${parts.length}…`);
        await api.putContentChunk(draft.id, i, toBase64(part));
      }
      setProgress("Signing…");
      const out = await api.publishContentList(draft.id);
      setNotice(`Version ${out.version} published. Phones install it at their next sync (usually within 15 minutes of being opened or woken).`);
      setPicked(null);
      void load();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Upload failed. Nothing was published; try again.");
    } finally {
      setProgress(null);
    }
  };

  const current = data?.lists.find((l) => l.status === "published");
  const t = data?.threat;
  const feed = (label: string, f: { configured: boolean; last_error: string | null; last_success_at: string | null } | null | undefined, count: string | null, source: string) => (
    <li className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-sm">
      <span><span className="font-medium">{label}</span> <span className="text-xs text-muted">· {source}</span></span>
      {!f ? <span className="text-xs text-muted">Loading…</span> : !f.configured ? <span className="text-xs text-muted">Needs the ABUSECH_AUTH_KEY Worker secret</span> : (
        <span className="flex flex-wrap items-center gap-2">
          <span className="tnum">{count}</span>
          {f.last_error ? <Badge tone="danger">Last fetch failed ({f.last_error})</Badge> : <Badge>Updated {relative(f.last_success_at)}</Badge>}
        </span>
      )}
    </li>
  );
  return (
    <div className="space-y-4">
        <ErrorState error={error} />
        <Card>
          <CardHeader title="iPhone ad blocking"
            actions={current ? <Badge tone="ok">Version {current.version} · {current.rule_count.toLocaleString()} rules</Badge> : <Badge tone="warn">Nothing published</Badge>} />
          <CardBody className="space-y-3">
            <label className="flex flex-col gap-1 text-xs text-muted">Safari content-blocker list (.json)
              <input type="file" accept="application/json,.json" onChange={(e) => void pick(e)} disabled={!!progress}
                className="text-sm text-ink file:mr-3 file:h-8 file:rounded-md file:border file:border-line file:bg-surface file:px-3 file:text-sm" />
            </label>
            {picked && (picked.check.ok ? (
              <div className="flex flex-wrap items-center gap-3">
                <p className="text-sm">{picked.name}: {picked.check.rules.toLocaleString()} rules, {(picked.bytes.length / 1024 / 1024).toFixed(1)} MB. Checks passed.</p>
                <Button variant="primary" disabled={!!progress} onClick={() => void publish()}>Publish to phones</Button>
              </div>
            ) : (
              <div role="alert" className="text-sm text-danger">
                <p>Can't publish {picked.name}: {picked.check.problem}</p>
                {picked.check.examples.length > 0 && <ul className="mt-1 list-disc pl-5 font-mono text-xs">{picked.check.examples.map((x) => <li key={x}>{x}</li>)}</ul>}
              </div>
            ))}
            {progress && <p role="status" className="text-sm text-muted">{progress}</p>}
            {notice && <p role="status" className="text-sm">{notice}</p>}
            <p className="text-xs text-muted">Phones refuse a list that doesn't compile in Safari or would block ordinary sites, and keep their current one.</p>
          </CardBody>
          {data && data.lists.length > 0 && (
            <details className="border-t border-line">
              <summary className="cursor-pointer list-none px-4 py-2 text-xs font-medium text-muted hover:text-ink">History ({data.lists.length})</summary>
              <ul className="divide-y divide-line border-t border-line">
                {data.lists.map((l) => (
                  <li key={l.id} className="flex items-center justify-between gap-2 px-4 py-2 text-sm">
                    <span>Version {l.version} · {l.rule_count.toLocaleString()} rules</span>
                    <span className="flex items-center gap-2 text-xs text-muted">
                      {l.status === "published" ? <Badge tone="ok">Live</Badge> : l.status === "draft" ? <Badge>Unfinished upload</Badge> : null}
                      {relative(l.published_at ?? l.created_at)}
                    </span>
                  </li>
                ))}
              </ul>
            </details>
          )}
        </Card>
        <Card>
          <CardHeader title="Threat feeds" actions={<span className="text-xs text-muted">abuse.ch · every 15 min</span>} />
          <ul className="divide-y divide-line">
            {feed("Malicious domains", t, t?.configured ? `${(t.host_count ?? 0).toLocaleString()} domains` : null, "blocked on iPhones")}
            {feed("Known-malware files", malware, malware?.configured ? `${(malware.hash_count ?? 0).toLocaleString()} hashes` : null, "matched on Macs")}
          </ul>
          {t?.last_error?.includes("unknown_auth_key") && <p className="border-t border-line px-4 py-2 text-xs text-muted">abuse.ch didn't accept the key. Check ABUSECH_AUTH_KEY is your Auth-Key from auth.abuse.ch.</p>}
        </Card>
        <AgentUpdates />
    </div>
  );
}

export function Lists() {
  return <><PageHeader title="Device content" /><Page><DeviceContent /></Page></>;
}

