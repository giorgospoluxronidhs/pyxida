import type { QuarantinedChunkOut } from "../../../models/types";

/** Quarantined chunks: previews are untrusted text, rendered as plain text only. */
export function QuarantineTable({ items }: { items: QuarantinedChunkOut[] }) {
  if (items.length === 0) return <div className="chart-empty muted">No quarantined chunks.</div>;
  return (
    <div className="table-wrap">
      <table className="table">
        <thead>
          <tr><th scope="col">Document</th><th scope="col">Chunk</th><th scope="col">Score</th><th scope="col">Matched rules</th><th scope="col">Preview (untrusted)</th><th scope="col">When</th></tr>
        </thead>
        <tbody>
          {items.map((q) => (
            <tr key={q.id}>
              <td lang="el">{q.document_title}</td>
              <td>{q.chunk_index}</td>
              <td><strong>{q.score.toFixed(2)}</strong></td>
              <td className="small">{q.matched_rules.map((r) => <code key={r} className="rule">{r}</code>)}</td>
              <td className="preview">{q.preview}</td>
              <td className="small nowrap">{new Date(q.created_at).toLocaleString()}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
