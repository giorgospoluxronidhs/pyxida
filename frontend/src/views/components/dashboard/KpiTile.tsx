import type { ReactNode } from "react";

const TONE_TEXT = { good: "Healthy", warn: "Attention", bad: "Investigate" } as const;

/** Stat tile: label, hero value, context line. A tone adds a status dot + word (never colour alone). */
export function KpiTile({ label, value, sub, tone }: { label: string; value: ReactNode; sub?: ReactNode; tone?: "good" | "warn" | "bad" }) {
  return (
    <div className="kpi">
      <div className="kpi-top">
        <span className="kpi-label">{label}</span>
        {tone && <span className={`kpi-status kpi-status-${tone}`}><span className="dot" aria-hidden="true" />{TONE_TEXT[tone]}</span>}
      </div>
      <div className="kpi-value">{value}</div>
      {sub && <div className="kpi-sub">{sub}</div>}
    </div>
  );
}
