import { Button } from "./Button";
import { relative } from "../lib/format";

type Json = Record<string, unknown>;
const arr = (v: unknown): Json[] => (Array.isArray(v) ? (v as Json[]) : []);
const str = (v: unknown) => (typeof v === "string" ? v : null);

/** A Mac's forensic triage bundle: login items (removable), recent downloads and Gatekeeper's download history. */
export function ForensicsView({ output, isAdmin, onRemove }: { output: Json; isAdmin: boolean; onRemove: (path: string, sha256: string, label: string) => void }) {
  const persistence = arr(output.persistence);
  const users = arr(output.users);
  return (
    <div className="mt-2 space-y-3 text-xs">
      <p className="text-muted">Snapshot {relative(str(output.captured_at))} · last {String(output.window_days ?? 7)} days{output.truncated ? " · trimmed to fit" : ""}</p>
      <section>
        <h4 className="mb-1 text-sm font-medium">Login items ({persistence.length})</h4>
        <div className="max-h-72 overflow-auto rounded-md border border-line">
          <table className="w-full">
            <thead className="sticky top-0 bg-subtle text-left text-muted"><tr><th className="px-2 py-1">Label</th><th className="px-2 py-1">Runs</th><th className="px-2 py-1">Signed</th>{isAdmin && <th />}</tr></thead>
            <tbody className="divide-y divide-line">
              {persistence.map((p) => {
                const path = str(p.plistPath) ?? "", sha = str(p.plistSHA256) ?? "", label = str(p.label) ?? path.split("/").pop() ?? "?";
                const sig = str(p.signatureStatus);
                return (
                  <tr key={path}>
                    <td className="px-2 py-1"><span className="font-medium">{label}</span><span className="block font-mono text-muted break-all">{path}</span></td>
                    <td className="px-2 py-1 font-mono break-all">{str(p.executablePath) ?? "?"}</td>
                    <td className={`px-2 py-1 ${sig === "apple" || sig === "valid" ? "" : "text-danger"}`}>{sig === "valid" ? str(p.teamID) : sig}</td>
                    {isAdmin && <td className="px-2 py-1 text-right">
                      {!label.startsWith("com.apple.") && sha && <Button size="sm" variant="ghost" aria-label={`Remove ${label}`} onClick={() => onRemove(path, sha, label)}>Remove</Button>}
                    </td>}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
      {users.map((u) => {
        const downloads = (u.downloads ?? {}) as Json;
        const events = (u.quarantine_events ?? {}) as Json;
        return (
          <section key={String(u.user)} className="space-y-1">
            <h4 className="text-sm font-medium">{String(u.user)}</h4>
            <p className="text-muted">Downloads: {downloads.status === "ok" ? `${arr(downloads.items).length} in the window` : String(downloads.status ?? "unknown")}</p>
            {arr(downloads.items).length > 0 && (
              <ul className="space-y-0.5 rounded-md border border-line p-2">
                {arr(downloads.items).slice(0, 50).map((d) => (
                  <li key={String(d.name)} className="flex flex-wrap justify-between gap-2">
                    <span className="font-mono break-all">{String(d.name)}</span>
                    <span className="text-muted">{relative(str(d.modified_at))}{str(d.quarantine_agent) ? ` · via ${str(d.quarantine_agent)}` : ""}{str(d.sha256) ? ` · ${str(d.sha256)!.slice(0, 12)}…` : ""}</span>
                  </li>
                ))}
              </ul>
            )}
            <p className="text-muted">Gatekeeper download history: {events.status === "ok" ? `${arr(events.items).length} downloads` : String(events.status ?? "unknown")}</p>
            {arr(events.items).length > 0 && (
              <ul className="space-y-0.5 rounded-md border border-line p-2">
                {arr(events.items).slice(0, 50).map((e, i) => (
                  <li key={i} className="flex flex-wrap justify-between gap-2">
                    <span>{str(e.agent) ?? "?"} <span className="text-muted">from</span> <span className="font-mono">{str(e.origin_host) ?? str(e.data_host) ?? "?"}</span></span>
                    <span className="text-muted">{relative(str(e.at))}</span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        );
      })}
    </div>
  );
}
