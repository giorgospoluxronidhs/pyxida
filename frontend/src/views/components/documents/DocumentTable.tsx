import type { DocumentOut, User } from "../../../models/types";
import { Badge, type BadgeTone } from "../common/Badge";

const STATUS_TONE: Record<DocumentOut["status"], BadgeTone> = {
  processing: "info", indexed: "pass", partially_quarantined: "flag", quarantined: "block", failed: "error",
};
const SENS_TONE = { public: "pass", internal: "flag", confidential: "block" } as const;

export function DocumentTable({ docs, user, onDelete }: { docs: DocumentOut[]; user: User; onDelete: (d: DocumentOut) => void }) {
  if (docs.length === 0) return <div className="chart-empty muted">No documents visible to your role.</div>;
  return (
    <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Title</th><th scope="col">Sensitivity</th><th scope="col">Allowed roles</th><th scope="col">Status</th>
            <th scope="col">Chunks</th><th scope="col">Origin</th><th scope="col">Uploaded</th><th scope="col"><span className="sr-only">Actions</span></th>
          </tr>
        </thead>
        <tbody>
          {docs.map((d) => {
            const canDelete = user.role === "admin" || (d.uploaded_by !== null && d.uploaded_by.id === user.id);
            return (
              <tr key={d.id}>
                <td>
                  <div lang="el" className="doc-title">{d.title}</div>
                  <div className="small muted"><code>{d.source}</code> · {d.media_type}{d.page_count !== null ? ` · ${d.page_count} pages` : ""}</div>
                </td>
                <td><Badge tone={SENS_TONE[d.sensitivity]} icon={false}>{d.sensitivity}</Badge></td>
                <td className="small">{d.allowed_roles.join(", ")}</td>
                <td><Badge tone={STATUS_TONE[d.status]}>{d.status.replace("_", " ")}</Badge></td>
                <td className="small nowrap">{d.chunks_indexed}/{d.chunks_total}{d.chunks_quarantined > 0 && <span className="warn-text"> · {d.chunks_quarantined} quarantined</span>}</td>
                <td className="small">{d.origin}</td>
                <td className="small nowrap">{d.uploaded_by?.username ?? "system"}<div className="muted">{new Date(d.created_at).toLocaleDateString()}</div></td>
                <td>
                  {canDelete && (
                    <button type="button" className="btn btn-sm btn-danger"
                      onClick={() => { if (window.confirm(`Delete "${d.title}" and its vectors?`)) onDelete(d); }}>
                      Delete
                    </button>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
