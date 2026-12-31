import type { AuditEventOut } from "../../../models/types";
import { Badge } from "../common/Badge";

export function summarizeMetadata(md: Record<string, unknown>, max = 140): string {
  const s = JSON.stringify(md);
  if (!s || s === "{}") return "";
  return s.length > max ? `${s.slice(0, max)}…` : s;
}

export function RecentEventsTable({ events }: { events: AuditEventOut[] }) {
  return (
    <section className="card span-2">
      <header className="card-head"><h3>Recent high / critical security events</h3></header>
      {events.length === 0 ? <div className="chart-empty muted">No high or critical events.</div> : (
        <div className="table-wrap">
          <table className="table table-compact">
            <thead>
              <tr><th scope="col">Time</th><th scope="col">Severity</th><th scope="col">Event</th><th scope="col">User</th><th scope="col">Endpoint</th><th scope="col">Details</th></tr>
            </thead>
            <tbody>
              {events.map((e) => (
                <tr key={e.id}>
                  <td className="nowrap">{new Date(e.ts).toLocaleString()}</td>
                  <td><Badge tone={e.severity} icon={false}>{e.severity}</Badge></td>
                  <td><code>{e.event_type}</code></td>
                  <td>{e.username ?? "anonymous"}{e.role ? <span className="muted"> ({e.role})</span> : null}</td>
                  <td className="small"><code>{e.endpoint ?? "—"}</code></td>
                  <td className="small mono-wrap">{summarizeMetadata(e.metadata)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
