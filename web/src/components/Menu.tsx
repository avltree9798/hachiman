import { useEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";

export interface MenuItem { label: string; onSelect: () => void; danger?: boolean; disabled?: boolean; separatorBefore?: boolean }

/** A button that opens a short list of actions (WAI-ARIA menu button): Escape and outside clicks close it,
 * arrow keys move between items, focus returns to the button. */
export function Menu({ label, items, trigger, align = "right" }: { label: string; items: MenuItem[]; trigger?: ReactNode; align?: "left" | "right" }) {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const itemRefs = useRef<(HTMLButtonElement | null)[]>([]);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => { if (!root.current?.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("mousedown", close);
    itemRefs.current.find((b) => b && !b.disabled)?.focus();
    return () => document.removeEventListener("mousedown", close);
  }, [open]);
  const keys = (e: KeyboardEvent) => {
    if (e.key === "Escape") { setOpen(false); button.current?.focus(); return; }
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();
    const live = itemRefs.current.filter((b): b is HTMLButtonElement => !!b && !b.disabled);
    const i = live.indexOf(document.activeElement as HTMLButtonElement);
    live[(i + (e.key === "ArrowDown" ? 1 : -1) + live.length) % live.length]?.focus();
  };
  return (
    <div ref={root} className="relative" onKeyDown={keys}>
      <button ref={button} type="button" aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen((v) => !v)}
        className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line bg-surface px-3 text-sm font-medium text-ink hover:bg-subtle">
        {trigger ?? label}
        <svg aria-hidden viewBox="0 0 20 20" className="h-3.5 w-3.5 text-muted" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="m6 8 4 4 4-4" /></svg>
      </button>
      {open && (
        <div role="menu" aria-label={label}
          className={`absolute z-20 mt-1 min-w-48 overflow-hidden rounded-md border border-line bg-surface py-1 shadow-lg ${align === "right" ? "right-0" : "left-0"}`}>
          {items.map((it, i) => (
            <div key={it.label}>
              {it.separatorBefore && <div role="separator" className="my-1 border-t border-line" />}
              <button ref={(el) => { itemRefs.current[i] = el; }} role="menuitem" type="button" disabled={it.disabled}
                onClick={() => { setOpen(false); it.onSelect(); }}
                className={`block w-full px-3 py-1.5 text-left text-sm hover:bg-subtle focus:bg-subtle focus:outline-none disabled:opacity-50 ${it.danger ? "text-danger" : "text-ink"}`}>
                {it.label}
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
