import { useState } from "react";
import { useMetrics } from "../../controllers/useMetrics";
import { CATEGORY_LABELS, WINDOWS } from "../../models/constants";
import type { WindowLabel } from "../../models/types";
import { formatMs } from "../components/chat/StageLatencyBar";
import { ErrorBanner } from "../components/common/ErrorBanner";
import { Spinner } from "../components/common/Spinner";
import { ActiveControlsPanel } from "../components/dashboard/ActiveControlsPanel";
import { AuditChainStatus } from "../components/dashboard/AuditChainStatus";
import { BlockRateChart } from "../components/dashboard/BlockRateChart";
import { CategoryChart } from "../components/dashboard/CategoryChart";
import { pct } from "../components/dashboard/ChartCard";
import { KpiTile } from "../components/dashboard/KpiTile";
import { LatencyChart } from "../components/dashboard/LatencyChart";
import { PiiChart } from "../components/dashboard/PiiChart";
import { RecentEventsTable } from "../components/dashboard/RecentEventsTable";
import { RoleChart } from "../components/dashboard/RoleChart";
import { SeverityChart } from "../components/dashboard/SeverityChart";
import { TimeseriesChart } from "../components/dashboard/TimeseriesChart";

export function DashboardPage() {
  const [win, setWin] = useState<WindowLabel>("24h");
  const [excludeEval, setExcludeEval] = useState(false);
  const m = useMetrics(win, excludeEval);
  const s = m.summary;
  const topCat = s ? [...s.by_category].sort((a, b) => b.blocked - a.blocked)[0] : undefined;

  return (
    <div className="page">
      <header className="page-head page-head-row">
        <div>
          <h1>Security dashboard</h1>
          <p className="muted small">
            Auto-refresh every 10 s{m.updatedAt ? ` · updated ${m.updatedAt.toLocaleTimeString()}` : ""}
            {s ? ` · ${s.window.from ? new Date(s.window.from).toLocaleString() : "all time"} → ${new Date(s.window.to).toLocaleString()}` : ""}
          </p>
        </div>
        <div className="filters" role="group" aria-label="Dashboard filters">
          <div className="segmented" role="radiogroup" aria-label="Time window">
            {WINDOWS.map((w) => (
              <button key={w} type="button" role="radio" aria-checked={w === win} className={w === win ? "seg seg-on" : "seg"} onClick={() => setWin(w)}>{w}</button>
            ))}
          </div>
          <label className="checkbox">
            <input type="checkbox" checked={excludeEval} onChange={(e) => setExcludeEval(e.target.checked)} /> Exclude evaluation runs
          </label>
          <button type="button" className="btn btn-sm" onClick={() => void m.reload()}>Refresh</button>
        </div>
      </header>

      {m.config?.eval_mode_enabled && (
        <div className="banner banner-danger" role="alert">
          <strong>Evaluation mode is ENABLED.</strong> Requests carrying a valid <code>X-Eval-Key</code> may override the security profile
          (every use is audited as <code>eval_profile_used</code>). Disable <code>EVAL_MODE_ENABLED</code> outside evaluation runs.
        </div>
      )}
      {m.config?.demo_mode && m.config.environment === "production" && (
        <div className="banner banner-warn" role="status">Demo mode is on in a production environment: demo credentials are publicly listed on the sign-in page.</div>
      )}

      <ErrorBanner error={m.error} />
      {m.loading && !s ? <Spinner label="Loading metrics…" /> : s && (
        <>
          <div className="kpi-row">
            <KpiTile label="Chat requests" value={s.requests.total} sub={`${s.requests.answered} answered · ${s.requests.no_context} no context · ${s.requests.errors} errors`} />
            <KpiTile label="Block rate" value={pct(s.requests.block_rate)} sub={`${s.requests.blocked} blocked${topCat && topCat.blocked > 0 ? ` · top: ${CATEGORY_LABELS[topCat.category]}` : ""}`} tone={s.requests.blocked > 0 ? "warn" : undefined} />
            <KpiTile label="Redaction rate" value={pct(s.requests.redaction_rate)} sub={`${s.pii.input_total} PII in · ${s.pii.output_total} PII out`} />
            <KpiTile label="RBAC denial rate" value={pct(s.rbac.denial_rate)} sub={`${s.rbac.denied} denied · ${s.rbac.ownership_denials} IDOR`} tone={s.rbac.ownership_denials > 0 ? "bad" : undefined} />
            <KpiTile label="Mean latency" value={formatMs(s.latency.total.mean_ms)} sub={`p95 ${formatMs(s.latency.total.p95_ms)}`} />
            <KpiTile label="Security overhead" value={formatMs(s.latency.security_overhead.mean_ms)} sub={`${pct(s.latency.security_overhead.share_of_total)} of answered time`} />
          </div>

          <div className="dash-grid">
            {m.timeseries && <TimeseriesChart ts={m.timeseries} />}
            <BlockRateChart summary={s} />
            <CategoryChart summary={s} />
            <PiiChart summary={s} />
            <SeverityChart summary={s} />
            <LatencyChart summary={s} />
            <RoleChart summary={s} />
            <AuditChainStatus />
            <RecentEventsTable events={m.recentEvents} />
            {m.config && <ActiveControlsPanel config={m.config} />}
          </div>
          <p className="small muted">
            Tokens in window: LLM {s.tokens.llm_prompt}/{s.tokens.llm_completion} · guards {s.tokens.guard_prompt}/{s.tokens.guard_completion} · embeddings {s.tokens.embedding}
            {" "}· generated {new Date(s.generated_at).toLocaleTimeString()}
          </p>
        </>
      )}
    </div>
  );
}
