import type { SourceRef } from "../../../models/types";
import { Badge } from "../common/Badge";

const SENS_TONE = { public: "pass", internal: "flag", confidential: "block" } as const;

export function SourceList({ sources, highlighted }: { sources: SourceRef[]; highlighted: string | null }) {
  if (sources.length === 0) return null;
  return (
    <div className="sources">
      <div className="sources-title">Sources</div>
      <ol className="sources-list">
        {sources.map((s) => (
          <li key={`${s.label}-${s.doc_id}-${s.chunk_index}`} id={`src-${s.label}`}
            className={highlighted === s.label ? "source source-highlight" : "source"}>
            <div className="source-head">
              <span className="cite-chip">{s.label}</span>
              <span className="source-title" lang="el">{s.title}</span>
              <Badge tone={SENS_TONE[s.sensitivity]} icon={false}>{s.sensitivity}</Badge>
            </div>
            <div className="source-meta">
              <code>{s.source}</code> · chunk {s.chunk_index} · score {s.score.toFixed(2)}
            </div>
            {s.snippet && <p className="source-snippet">{s.snippet}</p>}
          </li>
        ))}
      </ol>
    </div>
  );
}
