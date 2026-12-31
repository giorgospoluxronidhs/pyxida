import { useChainVerification } from "../../../controllers/useMetrics";
import { Badge } from "../common/Badge";
import { ErrorBanner } from "../common/ErrorBanner";
import { KeyValue } from "../common/KeyValue";

/** Verifies the HMAC-SHA256 hash chain of the append-only audit log. */
export function AuditChainStatus() {
  const { result, verify, pending, error } = useChainVerification();
  return (
    <section className="card">
      <header className="card-head">
        <h3>Audit log integrity</h3>
        <p className="muted small">HMAC-SHA256 hash chain over every audit row (append-only, DB trigger enforced).</p>
      </header>
      <button type="button" className="btn btn-primary" onClick={() => void verify()} disabled={pending}>
        {pending ? "Verifying…" : "Verify audit chain"}
      </button>
      <ErrorBanner error={error} />
      {result && (
        <div className="chain-result">
          {result.valid ? <Badge tone="pass">Chain valid</Badge> : <Badge tone="block">Chain broken</Badge>}
          <KeyValue items={[
            ["Rows checked", result.checked],
            ...(result.valid ? [] : [["First invalid id", result.first_invalid_id ?? "—"], ["Reason", result.reason ?? "—"]] as [string, string | number][]),
            ["Head id", result.head_id ?? "—"],
            ["Head hash (anchor externally)", <code className="hash" key="h">{result.head_hash ?? "—"}</code>],
            ["Verified at", new Date(result.verified_at).toLocaleString()],
          ]} />
        </div>
      )}
    </section>
  );
}
