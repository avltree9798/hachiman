import type { ReactNode } from "react";
import { Button } from "./Button";
import { IconRefresh } from "./Icons";

export function Skeleton({ rows = 4, label = "Loading" }: { rows?: number; label?: string }) {
  return (
    <div className="space-y-2 p-4" aria-busy="true" aria-label={label} role="status">
      {Array.from({ length: rows }).map((_, i) => <div key={i} className="h-8 animate-pulse rounded bg-subtle" />)}
    </div>
  );
}

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div role="status" className="px-4 py-12 text-center">
      <p className="text-sm font-medium">{title}</p>
      {children && <p className="mx-auto mt-1 max-w-sm text-xs text-muted">{children}</p>}
    </div>
  );
}

export function ErrorState({ error, onRetry }: { error: string | null; onRetry?: () => void }) {
  if (!error) return null;
  return (
    <div role="alert" className="flex items-center justify-between gap-3 rounded-md border border-danger/30 bg-danger/5 px-3 py-2 text-sm text-danger">
      <span>{error}</span>
      {onRetry && <Button size="sm" variant="secondary" onClick={onRetry}><IconRefresh />Retry</Button>}
    </div>
  );
}
