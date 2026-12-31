import { useState } from "react";
import { useAuth } from "../../controllers/useAuth";
import { useDocuments, useQuarantine } from "../../controllers/useDocuments";
import type { UploadInput } from "../../models/services/documentService";
import { Badge } from "../components/common/Badge";
import { ErrorBanner, Notice } from "../components/common/ErrorBanner";
import { Pagination } from "../components/common/Pagination";
import { Spinner } from "../components/common/Spinner";
import { DocumentTable } from "../components/documents/DocumentTable";
import { QuarantineTable } from "../components/documents/QuarantineTable";
import { UploadForm } from "../components/documents/UploadForm";

const DEFAULT_MAX_UPLOAD_MB = 10; // MAX_UPLOAD_MB default; the server enforces the real limit (413)

export function DocumentsPage() {
  const { user } = useAuth();
  const docs = useDocuments();
  const [qKey, setQKey] = useState(0);
  const quarantine = useQuarantine(qKey);
  if (!user) return null;

  const onUpload = async (input: UploadInput) => {
    const ok = await docs.upload(input);
    if (ok) setQKey((k) => k + 1);
    return ok;
  };
  const r = docs.lastReport;

  return (
    <div className="page">
      <header className="page-head">
        <h1>Knowledge base documents</h1>
        <p className="muted">Every chunk carries <code>allowed_roles</code> and <code>sensitivity</code>; retrieval filters on them server-side for the requesting role.</p>
      </header>
      <div className="docs-grid">
        <div>
          <UploadForm userRole={user.role} maxUploadMb={DEFAULT_MAX_UPLOAD_MB} uploading={docs.uploading} onUpload={onUpload} />
          <ErrorBanner error={docs.uploadError} />
          {r && (
            <Notice tone={r.report.chunks_quarantined > 0 ? "warn" : "success"}>
              <strong lang="el">{r.document.title}</strong> ingested: {r.report.chunks_indexed}/{r.report.chunks_total} chunks indexed,{" "}
              {r.report.chunks_quarantined} quarantined ({Math.round(r.report.duration_ms)} ms).{" "}
              <Badge tone={r.document.status === "indexed" ? "pass" : "flag"}>{r.document.status.replace("_", " ")}</Badge>
            </Notice>
          )}
        </div>
        <section className="card">
          <header className="card-head"><h3>Documents visible to you</h3></header>
          <ErrorBanner error={docs.error ?? docs.deleteError} />
          {docs.loading && !docs.page ? <Spinner /> : (
            <>
              <DocumentTable docs={docs.page?.items ?? []} user={user} onDelete={(d) => void docs.remove(d)} />
              {docs.page && <Pagination total={docs.page.total} limit={docs.pageSize} offset={docs.offset} onChange={docs.setOffset} />}
            </>
          )}
        </section>
      </div>
      <section className="card">
        <header className="card-head">
          <h3>Quarantined chunks</h3>
          <p className="muted small">Chunks flagged by the ingestion injection scan. They are stored only in PostgreSQL and are never embedded or retrievable.</p>
        </header>
        <ErrorBanner error={quarantine.error} />
        {quarantine.loading && !quarantine.page ? <Spinner /> : (
          <>
            <QuarantineTable items={quarantine.page?.items ?? []} />
            {quarantine.page && <Pagination total={quarantine.page.total} limit={quarantine.pageSize} offset={quarantine.offset} onChange={quarantine.setOffset} />}
          </>
        )}
      </section>
    </div>
  );
}
