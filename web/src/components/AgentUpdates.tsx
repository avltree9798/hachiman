import { useCallback, useEffect, useState } from "react";
import { ApiError, api } from "../api/client";
import type { AgentUpdatesOverview } from "../api/types";
import { Badge } from "./Badge";
import { Button } from "./Button";
import { Card, CardBody, CardHeader } from "./Card";
import { relative } from "../lib/format";

const input = "h-8 rounded-md border border-line bg-surface px-2.5 text-sm text-ink focus:border-accent";

/** Mac agent self-update: register a release the release workflow uploaded to R2, roll it out, or turn on automatic updates. */
export function AgentUpdates() {
  const [data, setData] = useState<AgentUpdatesOverview | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(async () => {
    try { setData(await api.agentReleases()); } catch (e) { setError(e instanceof ApiError ? e.message : "Couldn't load agent releases."); }
  }, []);
  useEffect(() => { void load(); }, [load]);
  const fail = (e: unknown, fallback: string) => setError(e instanceof ApiError ? e.message : fallback);

  const register = async (version: string) => {
    setError(null); setNotice(null);
    try {
      await api.registerAgentRelease(version);
      setNotice(`Version ${version} registered. Nothing is sent to Macs until you update them or turn on automatic updates.`);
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
      <CardHeader title="Mac agent updates" actions={<span className="text-xs text-muted" title="Macs install a release only if every binary is signed by your team, is newer than what they run, and matches the SHA-256 registered here.">Signed releases only</span>} />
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
        {data && data.available.length > 0 && (
          <div className="space-y-1">
            <p className="text-xs font-medium text-muted">Uploaded by the release workflow, not registered yet</p>
            <ul className="divide-y divide-line rounded-md border border-line">
              {data.available.map((v) => (
                <li key={v} className="flex items-center justify-between gap-2 px-3 py-2">
                  <span className="font-medium">{v}</span>
                  <Button size="sm" onClick={() => void register(v)}>Register {v}</Button>
                </li>
              ))}
            </ul>
          </div>
        )}
        {data && !data.bucket_configured && <p className="text-xs text-muted">The release bucket isn't bound to this console (RELEASES).</p>}
        <p className="text-xs text-muted">To publish a version, push a tag such as agent-v1.1.0. The release workflow builds, signs and uploads it.</p>
      </CardBody>
    </Card>
  );
}
