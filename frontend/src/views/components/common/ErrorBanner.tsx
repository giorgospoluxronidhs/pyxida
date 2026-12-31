import type { ReactNode } from "react";
import type { ApiError } from "../../../models/apiClient";

function detailLines(details: unknown): string[] {
  if (!Array.isArray(details)) return [];
  return details.slice(0, 5).map((d) => {
    if (d && typeof d === "object") {
      const o = d as { loc?: unknown; msg?: unknown };
      const loc = Array.isArray(o.loc) ? o.loc.filter((x) => x !== "body").join(".") : "";
      return `${loc ? `${loc}: ` : ""}${typeof o.msg === "string" ? o.msg : "invalid value"}`;
    }
    return String(d);
  });
}

export function ErrorBanner({ error, onDismiss }: { error: ApiError | null; onDismiss?: () => void }) {
  if (!error) return null;
  const lines = detailLines(error.details);
  return (
    <div className="banner banner-error" role="alert">
      <div className="banner-body">
        <strong>{error.message}</strong>
        {lines.length > 0 && (
          <ul className="banner-details">
            {lines.map((l, i) => <li key={i}>{l}</li>)}
          </ul>
        )}
        <div className="banner-meta">
          <code>{error.code}</code>
          {error.status > 0 && <span> · HTTP {error.status}</span>}
          {error.retryAfterS !== null && <span> · retry after {error.retryAfterS}s</span>}
          {error.requestId && <span> · request {error.requestId}</span>}
        </div>
      </div>
      {onDismiss && (
        <button type="button" className="btn-icon" onClick={onDismiss} aria-label="Dismiss error">{"✕"}</button>
      )}
    </div>
  );
}

export function Notice({ children, tone = "info" }: { children: ReactNode; tone?: "info" | "warn" | "success" }) {
  return <div className={`banner banner-${tone}`} role="status">{children}</div>;
}
