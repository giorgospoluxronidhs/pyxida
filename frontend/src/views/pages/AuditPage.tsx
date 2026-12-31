import { Fragment, useState, type FormEvent } from "react";
import { AUDIT_PAGE_SIZE, useAudit } from "../../controllers/useAudit";
import { AUDIT_EVENT_TYPES, SEVERITIES } from "../../models/constants";
import type { AuditFilters } from "../../models/services/auditService";
import type { Severity } from "../../models/types";
import { Badge } from "../components/common/Badge";
import { ErrorBanner } from "../components/common/ErrorBanner";
import { Pagination } from "../components/common/Pagination";
import { Spinner } from "../components/common/Spinner";
import { AuditChainStatus } from "../components/dashboard/AuditChainStatus";
import { summarizeMetadata } from "../components/dashboard/RecentEventsTable";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function toIso(local: string): string | undefined {
  if (!local) return undefined;
  const d = new Date(local);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}

export function AuditPage() {
  const audit = useAudit();
  const [eventType, setEventType] = useState("");
  const [severity, setSeverity] = useState<Severity | "">("");
  const [userId, setUserId] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [expanded, setExpanded] = useState<number | null>(null);
  const userIdInvalid = userId.trim() !== "" && !UUID_RE.test(userId.trim());

  const apply = (e: FormEvent) => {
    e.preventDefault();
    if (userIdInvalid) return;
    const f: AuditFilters = {};
    if (eventType) f.event_type = eventType;
    if (severity) f.severity = severity;
    if (userId.trim()) f.user_id = userId.trim();
    const fi = toIso(from);
    const ti = toIso(to);
    if (fi) f.from = fi;
    if (ti) f.to = ti;
    audit.setFilters(f);
  };
  const reset = () => {
    setEventType(""); setSeverity(""); setUserId(""); setFrom(""); setTo("");
    audit.setFilters({});
  };

  return (
    <div className="page">
      <header className="page-head">
        <h1>Audit log</h1>
        <p className="muted">Append-only, HMAC hash-chained security events. Metadata is sanitised server-side and never contains raw prompts.</p>
      </header>
      <form className="card filter-bar" onSubmit={apply} aria-label="Audit filters">
        <div className="form-row">
          <label htmlFor="f-event">Event type</label>
          <select id="f-event" value={eventType} onChange={(e) => setEventType(e.target.value)}>
            <option value="">Any</option>
            {AUDIT_EVENT_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
        </div>
        <div className="form-row">
          <label htmlFor="f-sev">Severity</label>
          <select id="f-sev" value={severity} onChange={(e) => setSeverity(e.target.value as Severity | "")}>
            <option value="">Any</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </div>
        <div className="form-row">
          <label htmlFor="f-user">User id</label>
          <input id="f-user" type="text" value={userId} placeholder="uuid" onChange={(e) => setUserId(e.target.value)} aria-invalid={userIdInvalid} />
          {userIdInvalid && <span className="field-error">Not a UUID.</span>}
        </div>
        <div className="form-row">
          <label htmlFor="f-from">From</label>
          <input id="f-from" type="datetime-local" value={from} onChange={(e) => setFrom(e.target.value)} />
        </div>
        <div className="form-row">
          <label htmlFor="f-to">To</label>
          <input id="f-to" type="datetime-local" value={to} onChange={(e) => setTo(e.target.value)} />
        </div>
        <div className="filter-actions">
          <button type="submit" className="btn btn-primary">Apply</button>
          <button type="button" className="btn" onClick={reset}>Reset</button>
        </div>
      </form>

      <section className="card">
        <ErrorBanner error={audit.error} />
        {audit.loading && !audit.page ? <Spinner /> : audit.page && (
          <>
            <div className="table-wrap">
              <table className="table table-compact">
                <thead>
                  <tr>
                    <th scope="col">#</th><th scope="col">Time</th><th scope="col">Severity</th><th scope="col">Event</th>
                    <th scope="col">User</th><th scope="col">IP</th><th scope="col">Endpoint</th><th scope="col">Metadata</th>
                  </tr>
                </thead>
                <tbody>
                  {audit.page.items.length === 0 && <tr><td colSpan={8} className="muted">No events match.</td></tr>}
                  {audit.page.items.map((e) => (
                    <Fragment key={e.id}>
                      <tr className="clickable" onClick={() => setExpanded(expanded === e.id ? null : e.id)}>
                        <td>{e.id}</td>
                        <td className="nowrap">{new Date(e.ts).toLocaleString()}</td>
                        <td><Badge tone={e.severity} icon={false}>{e.severity}</Badge></td>
                        <td><code>{e.event_type}</code></td>
                        <td>{e.username ?? "anonymous"}{e.role ? <span className="muted"> ({e.role})</span> : null}</td>
                        <td className="small">{e.ip ?? "—"}</td>
                        <td className="small"><code>{e.endpoint ?? "—"}</code></td>
                        <td className="small mono-wrap">
                          <button type="button" className="btn-link" aria-expanded={expanded === e.id}>
                            {summarizeMetadata(e.metadata, 80) || "{}"}
                          </button>
                        </td>
                      </tr>
                      {expanded === e.id && (
                        <tr className="detail-row">
                          <td colSpan={8}>
                            <pre className="json">{JSON.stringify(e.metadata, null, 2)}</pre>
                            <div className="small muted">request <code>{e.request_id ?? "—"}</code> · user id <code>{e.user_id ?? "—"}</code></div>
                            <div className="small muted">prev_hash <code className="hash">{e.prev_hash}</code></div>
                            <div className="small muted">hash <code className="hash">{e.hash}</code></div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination total={audit.page.total} limit={AUDIT_PAGE_SIZE} offset={audit.offset} onChange={audit.setOffset} />
          </>
        )}
      </section>
      <AuditChainStatus />
    </div>
  );
}
