import type { ReactNode } from "react";
import type { StatusView } from "../lib/status";
import { IconBan, IconCheck, IconQuestion, IconWarn } from "./Icons";

const tones = {
  ok: "text-ok bg-ok/10 ring-ok/25",
  warn: "text-warn bg-warn/10 ring-warn/25",
  danger: "text-danger bg-danger/10 ring-danger/25",
  unknown: "text-unknown bg-unknown/10 ring-unknown/25",
  neutral: "text-muted bg-subtle ring-line",
  accent: "text-accent bg-accent/10 ring-accent/25",
} as const;
export type Tone = keyof typeof tones;

export function Badge({ tone = "neutral", icon, children }: { tone?: Tone; icon?: ReactNode; children: ReactNode }) {
  return (
    <span className={`inline-flex items-center gap-1 whitespace-nowrap rounded px-1.5 py-0.5 text-xs font-medium ring-1 ring-inset ${tones[tone]}`}>
      {icon}
      {children}
    </span>
  );
}

/** Protection status. The state is always written out with an icon, never colour alone (NFR-14). */
export function StatusBadge({ view }: { view: StatusView }) {
  const icon = view.tone === "ok" ? <IconCheck /> : view.tone === "warn" ? <IconWarn /> : view.label === "Revoked" ? <IconBan /> : <IconQuestion />;
  return <Badge tone={view.tone} icon={icon}>{view.label}</Badge>;
}

const sevClass: Record<string, string> = {
  critical: "bg-sev-critical", high: "bg-sev-high", medium: "bg-sev-medium", low: "bg-sev-low", informational: "bg-sev-info",
};
export function SeverityBadge({ severity }: { severity: string }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium capitalize">
      <span aria-hidden="true" className={`h-2 w-2 rounded-sm ${sevClass[severity] ?? "bg-sev-info"}`} />
      {severity === "informational" ? "info" : severity}
    </span>
  );
}

const statusTone: Record<string, Tone> = { open: "accent", acknowledged: "warn", resolved: "ok", false_positive: "neutral" };
export function AlertStatusBadge({ status }: { status: string }) {
  const label = status.replace("_", " ");
  return <Badge tone={statusTone[status] ?? "neutral"}>{label.charAt(0).toUpperCase() + label.slice(1)}</Badge>;
}

export const severityColor = sevClass;

/** Literal class names so Tailwind's JIT keeps them (never build class strings at runtime). */
export const severityFill: Record<string, string> = {
  critical: "fill-sev-critical", high: "fill-sev-high", medium: "fill-sev-medium", low: "fill-sev-low", informational: "fill-sev-info",
};
