import type { ReactNode, ThHTMLAttributes, TdHTMLAttributes } from "react";

export function Table({ children, label }: { children: ReactNode; label: string }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-left text-sm" aria-label={label}>{children}</table>
    </div>
  );
}
export function Th({ className = "", ...p }: ThHTMLAttributes<HTMLTableCellElement>) {
  return <th scope="col" {...p} className={`sticky top-0 border-b border-line bg-subtle px-4 py-2 text-2xs font-semibold uppercase tracking-wide text-muted ${className}`} />;
}
export function Td({ className = "", ...p }: TdHTMLAttributes<HTMLTableCellElement>) {
  return <td {...p} className={`border-b border-line px-4 py-2.5 align-middle ${className}`} />;
}
export function Tr({ children, onClick }: { children: ReactNode; onClick?: () => void }) {
  return <tr className={`hover:bg-subtle/60 ${onClick ? "cursor-pointer" : ""}`} onClick={onClick}>{children}</tr>;
}
export function Mono({ children, title }: { children: ReactNode; title?: string }) {
  return <code className="font-mono text-xs text-muted" title={title}>{children}</code>;
}
