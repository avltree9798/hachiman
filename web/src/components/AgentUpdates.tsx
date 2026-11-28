import { useCallback, useEffect, useState, type FormEvent } from "react";
import { ApiError, api } from "../api/client";
import type { AgentUpdatesOverview } from "../api/types";
import { Badge } from "./Badge";
import { Button } from "./Button";
import { Card, CardBody, CardHeader } from "./Card";
import { relative } from "../lib/format";

const input = "h-8 rounded-md border border-line bg-surface px-2.5 text-sm text-ink focus:border-accent";
const VERSION = /^\d{1,4}\.\d{1,4}\.\d{1,4}$/;

/** Mac agent self-update: register a release built by scripts/release-macos-agent.sh, roll it out, or turn on automatic updates. */
export function AgentUpdates() {
  const [data, setData] = useState<AgentUpdatesOverview | null>(null);
  const [form, setForm] = useState({ version: "", url: "", sha256: "", size: "" });
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(async () => {
    try { setData(await api.agentReleases()); } catch (e) { setError(e instanceof ApiError ? e.message : "Couldn't load agent releases."); }
  }, []);
  useEffect(() => { void load(); }, [load]);
  const fail = (e: unknown, fallback: string) => setError(e instanceof ApiError ? e.message : fallback);

  const register = async (e: FormEvent) => {
    e.preventDefault();
    setError(null); setNotice(null);
    const size = Number(form.size);
    if (!VERSION.test(form.version.trim()) || !/^[0-9a-f]{64}$/.test(form.sha256.trim()) || !Number.isInteger(size) || size <= 0) {
      return setError("Paste the version, URL, SHA-256 and size exactly as release-macos-agent.sh printed them.");
    }
    try {
      await api.registerAgentRelease({ version: form.version.trim(), url: form.url.trim(), sha256: form.sha256.trim(), size });
      setForm({ version: "", url: "", sha256: "", size: "" });
      setNotice(`Version ${form.version.trim()} registered. Nothing is sent to Macs until you update them or turn on automatic updates.`);
      void load();
    } catch (err) { fail(err, "Couldn't register the release."); }
  };
  const deploy = async (version: string) => {
    if (!confirm(`Update every Mac older than ${version}? Each Mac verifies the release's signatures before installing it, then restarts its agent.`)) return;
    setError(null);
    try {
      const r = await api.deployAgentRelease(version);
      setNotice(`Update to ${version} sent to ${r.issued} Mac${r.issued === 1 ? "" : "s"}` + (r.up_to_date ? `; ${r.up_to_date} already up to date` : "")
        + (r.over_limit ? ". Only the first 50 were sent; run it again for the rest." : "."));
    } catch (err) { fail(err, "Couldn't send the update."); }
  };
  const setAuto = async (auto: boolean, target: string | null) => {
    setError(null);
    try { await api.setAgentUpdates({ auto_update: auto, target_version: target }); void load(); } catch (err) { fail(err, "Couldn't change automatic updates."); }
  };

  const latest = data?.releases[0]?.version ?? null;
  const versions = Object.entries(data?.fleet_versions ?? {}).sort();
  return (
    <Card>
      <CardHeader title="Mac agent updates" description="Macs install a release only if every binary is signed by your team, is newer than what they run, and matches the SHA-256 registered here." />
      <CardBody className="space-y-4 text-sm">
        {error && <p role="alert" className="text-danger">{error}</p>}
        {notice && <p role="status">{notice}</p>}
        {data && (
          <div className="flex flex-wrap items-center gap-3">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={data.auto_update} disabled={!latest}
                onChange={(e) => void setAuto(e.target.checked, data.target_version ?? latest)} />
              Update Macs automatically to
            </label>
            <select aria-label="Target version" className={`select ${input} pr-7`} value={data.target_version ?? latest ?? ""} disabled={!latest}
              onChange={(e) => void setAuto(data.auto_update, e.target.value)}>
              {data.releases.map((r) => <option key={r.version} value={r.version}>{r.version}</option>)}
            </select>
            <span className="text-xs text-muted">Checked every 15 minutes, up to 10 Macs at a time.</span>
          </div>
        )}
        {versions.length > 0 && <p className="text-muted">Macs now: {versions.map(([v, n]) => `${n} on ${v}`).join(", ")}.</p>}
        {data && data.releases.length > 0 && (
          <ul className="divide-y divide-line rounded-md border border-line">
            {data.releases.map((r) => (
              <li key={r.version} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                <span className="flex items-center gap-2">
                  <span className="font-medium">{r.version}</span>
                  {r.version === data.target_version && data.auto_update && <Badge tone="ok">Automatic</Badge>}
                  <span className="font-mono text-xs text-muted">{r.sha256.slice(0, 12)}… · {(r.size / 1024 / 1024).toFixed(1)} MB · {relative(r.created_at)}</span>
                </span>
                <Button size="sm" onClick={() => void deploy(r.version)}>Update Macs now</Button>
              </li>
            ))}
          </ul>
        )}
        <form onSubmit={(e) => void register(e)} className="grid gap-2 md:grid-cols-[7rem_1fr_1fr_8rem_auto] md:items-end">
          <label className="flex flex-col gap-1 text-xs text-muted">Version<input className={input} value={form.version} onChange={(e) => setForm({ ...form, version: e.target.value })} placeholder="1.1.0" /></label>
          <label className="flex flex-col gap-1 text-xs text-muted">Release URL<input className={`${input} font-mono`} value={form.url} onChange={(e) => setForm({ ...form, url: e.target.value })} /></label>
          <label className="flex flex-col gap-1 text-xs text-muted">SHA-256<input className={`${input} font-mono`} value={form.sha256} onChange={(e) => setForm({ ...form, sha256: e.target.value })} /></label>
          <label className="flex flex-col gap-1 text-xs text-muted">Size (bytes)<input className={input} inputMode="numeric" value={form.size} onChange={(e) => setForm({ ...form, size: e.target.value })} /></label>
          <Button type="submit">Register release</Button>
        </form>
        <p className="text-xs text-muted">Build and upload a release with scripts/release-macos-agent.sh TEAM_ID VERSION, then paste what it prints.</p>
      </CardBody>
    </Card>
  );
}
