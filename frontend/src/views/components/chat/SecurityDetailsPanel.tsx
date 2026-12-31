import { CATEGORY_LABELS, PII_LABELS, PII_TYPES, STAGE_LABELS, STAGE_LAYER, STATUS_LABELS, SUBSTAGE_DESCRIPTIONS } from "../../../models/constants";
import type { BlockInfo, PiiType, SecurityTelemetry } from "../../../models/types";
import { Badge } from "../common/Badge";
import { BlockedNotice } from "./BlockedNotice";
import { StageLatencyBar, formatMs } from "./StageLatencyBar";

function PiiCounts({ title, counts }: { title: string; counts: Partial<Record<PiiType, number>> }) {
  const entries = PII_TYPES.filter((t) => (counts[t] ?? 0) > 0);
  return (
    <div className="pii-counts">
      <div className="pii-counts-title">{title}</div>
      {entries.length === 0 ? <span className="muted">none</span> : (
        <ul>
          {entries.map((t) => (
            <li key={t}><mark className="pii-chip">[{t}]</mark> <span className="muted">{PII_LABELS[t]}</span> <strong>{counts[t]}</strong></li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** Full per-request security telemetry: 5 stages, latencies, sub-stages, PII, block info. */
export function SecurityDetailsPanel({ security, block }: { security: SecurityTelemetry; block: BlockInfo | null }) {
  const maxMs = Math.max(1, ...security.stages.map((s) => s.latency_ms ?? 0));
  const overheadPct = security.total_latency_ms > 0 ? (security.security_overhead_ms / security.total_latency_ms) * 100 : 0;
  return (
    <div className="sec-panel">
      <div className="sec-summary">
        <span>Profile <Badge tone={security.profile === "full" ? "pass" : security.profile === "heuristic" ? "flag" : "block"} icon={false}>{security.profile}</Badge></span>
        <span>Total <strong>{formatMs(security.total_latency_ms)}</strong></span>
        <span>Security overhead <strong>{formatMs(security.security_overhead_ms)}</strong> ({overheadPct.toFixed(0)}%)</span>
        <span>Telemetry <code>{security.detail}</code></span>
      </div>

      {block && <BlockedNotice block={block} />}

      <table className="stage-table">
        <caption className="sr-only">Pipeline stages</caption>
        <thead>
          <tr><th scope="col">Stage</th><th scope="col">Status</th><th scope="col">Latency</th></tr>
        </thead>
        <tbody>
          {security.stages.map((st) => (
            <StageRows key={st.name} stage={st} maxMs={maxMs} />
          ))}
        </tbody>
      </table>

      <div className="sec-grid">
        <PiiCounts title={`PII redacted in input (${security.pii.input_count})`} counts={security.pii.input_by_type} />
        <PiiCounts title={`PII redacted in output (${security.pii.output_count})`} counts={security.pii.output_by_type} />
        <div className="pii-counts">
          <div className="pii-counts-title">Retrieval</div>
          <ul>
            <li>Chunks used <strong>{security.retrieval.chunks}</strong></li>
            <li>Dropped by context scan / post-filter <strong>{security.retrieval.dropped}</strong></li>
            <li>Top score <strong>{security.retrieval.top_score === null ? "—" : security.retrieval.top_score.toFixed(2)}</strong></li>
            <li>Grounding score <strong>{security.grounding_score === null ? "—" : security.grounding_score.toFixed(2)}</strong></li>
            <li>Allowlisted output PII <strong>{security.pii.output_allowed_count}</strong></li>
          </ul>
        </div>
        <div className="pii-counts">
          <div className="pii-counts-title">Tokens</div>
          <ul>
            <li>LLM prompt / completion <strong>{security.tokens.llm_prompt} / {security.tokens.llm_completion}</strong></li>
            <li>Guards prompt / completion <strong>{security.tokens.guard_prompt} / {security.tokens.guard_completion}</strong></li>
            <li>Embedding <strong>{security.tokens.embedding}</strong></li>
          </ul>
        </div>
      </div>
      <div className="sec-footer muted">Request <code>{security.request_id}</code></div>
    </div>
  );
}

function StageRows({ stage, maxMs }: { stage: SecurityTelemetry["stages"][number]; maxMs: number }) {
  return (
    <>
      <tr className="stage-row">
        <th scope="row">
          <div>{STAGE_LABELS[stage.name]}</div>
          <div className="muted small">{STAGE_LAYER[stage.name]}</div>
        </th>
        <td><Badge tone={stage.status}>{STATUS_LABELS[stage.status]}</Badge></td>
        <td className="lat-cell"><StageLatencyBar latencyMs={stage.latency_ms} maxMs={maxMs} status={stage.status} /></td>
      </tr>
      {stage.substages.map((ss) => (
        <tr key={ss.name} className="substage-row">
          <td>
            <code title={SUBSTAGE_DESCRIPTIONS[`${stage.name}.${ss.name}`]}>{ss.name}</code>
            {SUBSTAGE_DESCRIPTIONS[`${stage.name}.${ss.name}`] && (
              <div className="muted small">{SUBSTAGE_DESCRIPTIONS[`${stage.name}.${ss.name}`]}</div>
            )}
          </td>
          <td>
            <Badge tone={ss.status}>{STATUS_LABELS[ss.status]}</Badge>
            {ss.category && <span className="small"> {CATEGORY_LABELS[ss.category] ?? ss.category}</span>}
          </td>
          <td className="small">
            {formatMs(ss.latency_ms)}
            {ss.score !== null && <> · score <strong>{ss.score.toFixed(2)}</strong></>}
            {ss.reason && <div className="muted">{ss.reason}</div>}
          </td>
        </tr>
      ))}
    </>
  );
}
