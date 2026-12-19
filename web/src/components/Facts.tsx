import type { ReactNode } from "react";

/** Label / value rows for a side panel. */
export function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="divide-y divide-line text-sm">
      {rows.map(([k, v]) => (
        <div key={k} className="flex items-center justify-between gap-3 px-4 py-2"><dt className="text-muted">{k}</dt><dd className="min-w-0 text-right">{v}</dd></div>
      ))}
    </dl>
  );
}
