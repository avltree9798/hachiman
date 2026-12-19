import type { ReactNode } from "react";
import type { Me } from "../api/types";
import { BrandMark, IconAlerts, IconAudit, IconDevices, IconGroups, IconHunt, IconIncidents, IconLists, IconSettings, IconVuln, IconOverview, IconPolicies } from "./Icons";

export const NAV = [
  { id: "overview", label: "Overview", icon: <IconOverview />, section: "Monitor" },
  { id: "alerts", label: "Alerts", icon: <IconAlerts /> },
  { id: "incidents", label: "Incidents", icon: <IconIncidents /> },
  { id: "hunts", label: "Hunt", icon: <IconHunt /> },
  { id: "devices", label: "Devices", icon: <IconDevices />, section: "Fleet" },
  { id: "vulnerabilities", label: "Vulnerabilities", icon: <IconVuln /> },
  { id: "groups", label: "Groups", icon: <IconGroups /> },
  { id: "policies", label: "Policies", icon: <IconPolicies /> },
  { id: "lists", label: "Lists", icon: <IconLists />, adminOnly: true, section: "Administration" },
  { id: "settings", label: "Settings", icon: <IconSettings />, adminOnly: true },
  { id: "audit", label: "Audit log", icon: <IconAudit />, adminOnly: true },
] as const;

export function Shell({ me, active, children }: { me: Me | null; active: string; children: ReactNode }) {
  const items = NAV.filter((n) => !("adminOnly" in n) || me?.role === "admin");
  return (
    <div className="min-h-screen md:grid md:grid-cols-[13.5rem_1fr]">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-10 focus:rounded focus:bg-surface focus:px-3 focus:py-2">Skip to content</a>
      <aside className="border-b border-line bg-surface md:sticky md:top-0 md:flex md:h-screen md:flex-col md:border-b-0 md:border-r">
        <div className="flex items-center gap-2 px-4 py-3 md:py-4">
          <BrandMark />
          <div className="leading-tight">
            <p className="text-sm font-semibold">Hachiman</p>
            <p className="max-w-[9rem] truncate text-2xs text-muted" title={me?.deployment_id}>{me?.deployment_id ?? "Fleet"}</p>
          </div>
        </div>
        <nav aria-label="Main" className="overflow-x-auto px-2 pb-2 md:flex-1 md:pb-0">
          <ul className="flex gap-1 md:flex-col">
            {items.map((n, i) => {
              const current = active === n.id || (n.id === "alerts" && active.startsWith("alert/")) || (n.id === "devices" && active.startsWith("device/"));
              return (
                <li key={n.id} className="contents">
                  {"section" in n && <p aria-hidden className={`hidden px-2.5 pb-1 pt-4 text-2xs font-medium uppercase tracking-wider text-muted/70 md:block${i === 0 ? " !pt-1" : ""}`}>{n.section}</p>}
                  <a href={`#/${n.id}`} aria-current={current ? "page" : undefined}
                    className={`flex items-center gap-2.5 whitespace-nowrap rounded-md px-2.5 py-1.5 text-sm transition-colors ${
                      current ? "bg-accent/10 font-medium text-accent" : "text-muted hover:bg-subtle hover:text-ink"}`}>
                    {n.icon}{n.label}
                  </a>
                </li>
              );
            })}
          </ul>
        </nav>
        {me && (
          <div className="hidden border-t border-line px-4 py-3 md:block">
            <p className="truncate text-xs font-medium" title={me.email ?? me.id}>{me.email ?? me.id.slice(0, 8)}</p>
            <p className="text-2xs text-muted"><span className="capitalize">{me.role}</span> · Workers {me.profile === "paid" ? "Paid" : "Free"}</p>
          </div>
        )}
      </aside>
      <div className="min-w-0">{children}</div>
    </div>
  );
}

export function PageHeader({ title, description, actions, back }: { title: string; description?: ReactNode; actions?: ReactNode; back?: ReactNode }) {
  return (
    <header className="border-b border-line bg-surface/60 px-4 py-4 md:px-8">
      {back}
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-lg font-semibold tracking-tight">{title}</h1>
          {description && <p className="mt-0.5 text-sm text-muted">{description}</p>}
        </div>
        {actions && <div className="flex items-center gap-2">{actions}</div>}
      </div>
    </header>
  );
}

export function Page({ children }: { children: ReactNode }) {
  return <div id="main" className="space-y-4 px-4 py-5 md:px-8 md:py-6">{children}</div>;
}
