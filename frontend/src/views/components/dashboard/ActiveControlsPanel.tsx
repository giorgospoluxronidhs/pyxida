import type { SecurityConfig } from "../../../models/types";
import { Badge } from "../common/Badge";
import { KeyValue } from "../common/KeyValue";

function OnOff({ on, label }: { on: boolean; label: string }) {
  return <li className="control"><Badge tone={on ? "pass" : "skipped"}>{on ? "on" : "off"}</Badge> {label}</li>;
}

/** Snapshot of active security controls from GET /admin/config (no secrets). */
export function ActiveControlsPanel({ config }: { config: SecurityConfig }) {
  const g = config.guards;
  return (
    <section className="card span-2">
      <header className="card-head">
        <h3>Active security controls</h3>
        <p className="muted small">Environment <code>{config.environment}</code> · default profile <code>{config.default_profile}</code> · telemetry <code>{config.telemetry_detail}</code></p>
      </header>
      <div className="controls-grid">
        <div>
          <h4>Guardrails</h4>
          <ul className="controls">
            <OnOff on={g.moderation} label="Moderation (input + output)" />
            <OnOff on={g.llm_classifier} label="LLM input classifier" />
            <OnOff on={g.tone_judge} label="Tone judge (output)" />
            <OnOff on={g.link_policy} label="Link policy" />
            <OnOff on={g.datamarking} label="Context datamarking" />
            <OnOff on={g.ner} label="NER-based PII (person names)" />
            <OnOff on={g.fail_closed} label="Fail closed on guard errors" />
            <li className="control"><Badge tone={g.grounding_mode === "off" ? "skipped" : g.grounding_mode === "block" ? "block" : "flag"} icon={false}>{g.grounding_mode}</Badge> Grounding check mode</li>
          </ul>
        </div>
        <div>
          <h4>Limits & retrieval</h4>
          <KeyValue items={[
            ["Max input chars", config.limits.max_input_chars],
            ["Chat / minute", config.limits.chat_per_minute],
            ["Chat / day", config.limits.chat_per_day],
            ["Max upload", `${config.limits.max_upload_mb} MB`],
            ["RAG top-k", config.rag.top_k],
            ["RAG min score", config.rag.min_score],
          ]} />
        </div>
        <div>
          <h4>Models & crypto</h4>
          <KeyValue items={[
            ["Chat model", config.models.chat],
            ["Guard model", config.models.guard],
            ["Embedding", config.models.embedding],
            ["Moderation", config.models.moderation],
            ["Message encryption", `${config.encryption.algorithm} (key ${config.encryption.active_key_id}, ${config.encryption.key_count} in ring)`],
            ["Audit chain", config.audit.chain],
            ["Demo mode", config.demo_mode ? "on" : "off"],
          ]} />
        </div>
      </div>
    </section>
  );
}
