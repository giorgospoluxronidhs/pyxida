import type { ReactNode } from "react";

export type BadgeTone = "pass" | "flag" | "block" | "skipped" | "error" | "info" | "neutral" | "low" | "medium" | "high" | "critical";

const ICONS: Partial<Record<BadgeTone, string>> = {
  pass: "✓", flag: "!", block: "✕", skipped: "–", error: "?",
};

/** Status pill: colour is never the only cue (icon + text label). */
export function Badge({ tone, children, title, icon = true }: { tone: BadgeTone; children: ReactNode; title?: string; icon?: boolean }) {
  const glyph = icon ? ICONS[tone] : undefined;
  return (
    <span className={`badge badge-${tone}`} title={title}>
      {glyph !== undefined && <span className="badge-icon" aria-hidden="true">{glyph}</span>}
      {children}
    </span>
  );
}
