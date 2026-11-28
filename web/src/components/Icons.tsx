import type { SVGProps } from "react";

/** Minimal inline icon set (stroke icons, 20×20). Decorative by default. */
function Icon({ children, ...p }: SVGProps<SVGSVGElement>) {
  return (
    <svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.6"
      strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false" {...p}>
      {children}
    </svg>
  );
}
export const IconOverview = () => <Icon><rect x="3" y="3" width="6" height="6" rx="1" /><rect x="11" y="3" width="6" height="6" rx="1" /><rect x="3" y="11" width="6" height="6" rx="1" /><rect x="11" y="11" width="6" height="6" rx="1" /></Icon>;
export const IconDevices = () => <Icon><rect x="3" y="4" width="14" height="9" rx="1.5" /><path d="M7 16h6M10 13v3" /></Icon>;
export const IconAlerts = () => <Icon><path d="M10 3 2.8 15.5a1 1 0 0 0 .9 1.5h12.6a1 1 0 0 0 .9-1.5Z" /><path d="M10 8v3.5M10 14h.01" /></Icon>;
export const IconIncidents = () => <Icon><circle cx="6" cy="6" r="2.5" /><circle cx="14" cy="6" r="2.5" /><circle cx="10" cy="14" r="2.5" /><path d="m7.5 8 1.5 3.6M12.5 8 11 11.6" /></Icon>;
export const IconPolicies = () => <Icon><path d="M10 2.5 4 5v4.5c0 3.6 2.5 6.6 6 8 3.5-1.4 6-4.4 6-8V5Z" /><path d="m7.5 10 1.8 1.8L13 8" /></Icon>;
export const IconSettings = () => <Icon><circle cx="10" cy="10" r="2.5" /><path d="M10 2.5v2M10 15.5v2M2.5 10h2M15.5 10h2M4.7 4.7l1.4 1.4M13.9 13.9l1.4 1.4M4.7 15.3l1.4-1.4M13.9 6.1l1.4-1.4" /></Icon>;
export const IconVuln = () => <Icon><path d="M10 2.5 3.5 5v4.5c0 4 2.8 6.9 6.5 8 3.7-1.1 6.5-4 6.5-8V5Z" /><path d="M10 7v3.5M10 13h.01" /></Icon>;
export const IconAudit = () => <Icon><path d="M6 3h6l3 3v11H6Z" /><path d="M12 3v3h3M8.5 10h4M8.5 13h4" /></Icon>;
export const IconGroups = () => <Icon><rect x="2.5" y="4" width="7" height="5" rx="1" /><rect x="10.5" y="11" width="7" height="5" rx="1" /><path d="M6 9v4.5h4.5" /></Icon>;
export const IconLists = () => <Icon><path d="M7 5.5h9M7 10h9M7 14.5h9" /><path d="M4 5.5h.01M4 10h.01M4 14.5h.01" /></Icon>;
export const IconHunt = () => <Icon><circle cx="9" cy="9" r="5.5" /><path d="m13 13 4 4" /></Icon>;
export const IconCheck = () => <Icon><path d="m4.5 10.5 3.5 3.5 7.5-8" /></Icon>;
export const IconWarn = () => <Icon><path d="M10 3 2.8 15.5a1 1 0 0 0 .9 1.5h12.6a1 1 0 0 0 .9-1.5Z" /><path d="M10 8v3.5M10 14h.01" /></Icon>;
export const IconQuestion = () => <Icon><circle cx="10" cy="10" r="7" /><path d="M8 8a2 2 0 1 1 2.8 1.8c-.5.3-.8.7-.8 1.2v.5M10 14h.01" /></Icon>;
export const IconBan = () => <Icon><circle cx="10" cy="10" r="7" /><path d="m5 5 10 10" /></Icon>;
export const IconRefresh = () => <Icon><path d="M16 10a6 6 0 1 1-1.8-4.3M16 4v3.5h-3.5" /></Icon>;
export const IconCopy = () => <Icon><rect x="7" y="7" width="9" height="9" rx="1.5" /><path d="M4 13V5a1 1 0 0 1 1-1h8" /></Icon>;
export const IconChevron = () => <Icon><path d="m8 5 5 5-5 5" /></Icon>;
export const IconArrowLeft = () => <Icon><path d="M12 5 7 10l5 5" /></Icon>;

export function BrandMark() {
  return (
    <svg viewBox="0 0 32 32" width="24" height="24" aria-hidden="true" focusable="false">
      <path d="M16 2 4 7v8c0 7.5 5.1 13.4 12 15 6.9-1.6 12-7.5 12-15V7z" fill="rgb(var(--accent))" />
      <path d="M10.5 16h11M16 10.5v11" stroke="rgb(var(--accent-ink))" strokeWidth="2.6" strokeLinecap="round" />
    </svg>
  );
}
