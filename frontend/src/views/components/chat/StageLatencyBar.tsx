import type { StageStatus } from "../../../models/types";

/** Horizontal bar; width is proportional to the slowest stage of the request. */
export function StageLatencyBar({ latencyMs, maxMs, status }: { latencyMs: number | null; maxMs: number; status: StageStatus }) {
  const pct = latencyMs === null || maxMs <= 0 ? 0 : Math.max(1.5, (latencyMs / maxMs) * 100);
  return (
    <div className="lat-bar" role="img" aria-label={latencyMs === null ? "not executed" : `${latencyMs.toFixed(1)} milliseconds`}>
      <div className={`lat-fill lat-${status}`} style={{ width: `${pct}%` }} />
      <span className="lat-value">{latencyMs === null ? "—" : formatMs(latencyMs)}</span>
    </div>
  );
}

export function formatMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return "—";
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)} s`;
  if (ms >= 10) return `${ms.toFixed(0)} ms`;
  return `${ms.toFixed(1)} ms`;
}
