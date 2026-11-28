import type { ButtonHTMLAttributes } from "react";

type Variant = "primary" | "secondary" | "ghost" | "danger";
const styles: Record<Variant, string> = {
  primary: "bg-accent text-accent-ink hover:bg-accent/90 border border-transparent",
  secondary: "bg-surface text-ink border border-line hover:bg-subtle",
  ghost: "bg-transparent text-muted border border-transparent hover:bg-subtle hover:text-ink",
  danger: "bg-surface text-danger border border-line hover:border-danger/50 hover:bg-danger/5",
};

export function Button({ variant = "secondary", size = "md", className = "", ...p }:
  ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; size?: "sm" | "md" }) {
  const sz = size === "sm" ? "h-7 px-2.5 text-xs" : "h-8 px-3 text-sm";
  return (
    <button
      {...p}
      className={`inline-flex items-center justify-center gap-1.5 rounded-md font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${sz} ${styles[variant]} ${className}`}
    />
  );
}
