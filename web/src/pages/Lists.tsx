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
export function Lists() {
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
  return (
    <>
      <PageHeader title="Lists" description="What your devices download from this console: iPhone block lists and Mac agent updates. Devices verify everything before installing it." />
      <Page>
        <ErrorState error={error} />
        <Card>
          <CardHeader title="Ad blocking"
            description={current ? `Version ${current.version}: ${current.rule_count.toLocaleString()} rules, published ${relative(current.published_at)}.` : "Nothing published yet. Phones block no ads until you publish a list."} />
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
            <p className="text-xs text-muted">Phones also refuse a list that doesn't compile in Safari, or that would block ordinary sites, and keep their current list. Ads inside YouTube videos can't be blocked by Safari content blockers.</p>
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="Malicious domains" description="Collected every 15 minutes from abuse.ch URLhaus (sites currently distributing malware). Popular and shared sites are never added." />
          <CardBody className="text-sm">
            {!t ? <p className="text-muted">Loading…</p> : !t.configured ? (
              <p>Not collecting yet. Add your free abuse.ch Auth-Key as the Worker secret <code className="font-mono">ABUSECH_AUTH_KEY</code>.</p>
            ) : (
              <div className="flex flex-wrap items-center gap-3">
                <span>{t.host_count.toLocaleString()} domains</span>
                {t.last_error ? <Badge tone="danger">Last fetch failed ({t.last_error})</Badge> : <Badge>Updated {relative(t.last_success_at)}</Badge>}
                {t.last_error?.includes("unknown_auth_key") && <span className="text-xs text-muted">abuse.ch didn't accept the key. Check ABUSECH_AUTH_KEY is your Auth-Key from auth.abuse.ch.</span>}
              </div>
            )}
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="Known-malware files" description="SHA-256s of malware samples reported in the last 60 days (abuse.ch MalwareBazaar). Macs match them locally against running programs, login items, apps and downloads." />
          <CardBody className="text-sm">
            {!malware ? <p className="text-muted">Loading…</p> : !malware.configured ? <p>Uses the same ABUSECH_AUTH_KEY as malicious domains.</p> : (
              <div className="flex flex-wrap items-center gap-3">
                <span>{malware.hash_count.toLocaleString()} hashes</span>
                {malware.last_error ? <Badge tone="danger">Last fetch failed ({malware.last_error})</Badge> : <Badge>Updated {relative(malware.last_success_at)}</Badge>}
              </div>
            )}
          </CardBody>
        </Card>
        <AgentUpdates />
        <Card>
          <CardHeader title="Ad list history" />
          {!data ? <p className="px-4 py-3 text-sm text-muted">Loading…</p> : data.lists.length === 0 ? <EmptyState title="No versions yet" /> : (
            <ul className="divide-y divide-line">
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
          )}
        </Card>
      </Page>
    </>
  );
}
