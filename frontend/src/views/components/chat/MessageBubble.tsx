import { useMemo, useState } from "react";
import type { ChatItem } from "../../../controllers/useChat";
import { CATEGORY_LABELS } from "../../../models/constants";
import { detectLang } from "../../../models/textSegments";
import { Badge } from "../common/Badge";
import { Icon } from "../common/Icon";
import { RedactedText } from "./RedactedText";
import { SecurityBadges } from "./SecurityBadges";
import { SecurityDetailsPanel } from "./SecurityDetailsPanel";
import { SourceList } from "./SourceList";

function time(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

export function MessageBubble({ item, defaultOpen = false }: { item: ChatItem; defaultOpen?: boolean }) {
  const { message: m, security, block } = item;
  const [open, setOpen] = useState(defaultOpen);
  const [highlight, setHighlight] = useState<string | null>(null);
  const labels = useMemo(() => new Set(m.sources.map((s) => s.label)), [m.sources]);
  const lang = useMemo(() => detectLang(m.content), [m.content]);
  const isUser = m.role === "user";

  const onCitation = (label: string) => {
    setHighlight(label);
    document.getElementById(`src-${label}`)?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  };

  return (
    <div className={`msg-row ${isUser ? "msg-row-user" : "msg-row-assistant"}`}>
    {!isUser && <span className={`msg-avatar${m.blocked ? " msg-avatar-blocked" : ""}`} aria-hidden="true"><Icon name={m.blocked ? "shield" : "compass"} size={16} /></span>}
    <article className={`msg ${isUser ? "msg-user" : "msg-assistant"}${m.blocked ? " msg-blocked" : ""}${item.pending ? " msg-pending" : ""}`}
      aria-label={isUser ? "Your message" : "Assistant answer"}>
      <header className="msg-head">
        <span className="msg-author">{isUser ? "You" : "Assistant"}</span>
        <span className="msg-time">{item.pending ? "sending…" : time(m.created_at)}</span>
        {m.blocked && <Badge tone="block">blocked</Badge>}
        {!isUser && m.status === "no_context" && <Badge tone="skipped" icon={false}>no context</Badge>}
        {m.threat_category && <Badge tone="flag" icon={false}>{CATEGORY_LABELS[m.threat_category] ?? m.threat_category}</Badge>}
        {m.pii_redactions > 0 && (
          <Badge tone="info" icon={false} title="PII was replaced by typed placeholders before storage">
            {m.pii_redactions} PII redacted
          </Badge>
        )}
        {!m.integrity_ok && <Badge tone="error" title="AES-GCM authentication failed for this stored message">integrity check failed</Badge>}
      </header>

      <div className="msg-body" lang={lang}>
        <RedactedText text={m.content} knownLabels={labels} onCitation={onCitation} />
      </div>

      {!isUser && <SourceList sources={m.sources} highlighted={highlight} />}

      {!isUser && !item.pending && (
        <footer className="msg-security">
          {security ? (
            <>
              <div className="msg-security-row">
                <span className="small muted">Pipeline</span>
                <SecurityBadges security={security} />
                <button type="button" className="btn btn-sm btn-ghost" aria-expanded={open} onClick={() => setOpen((o) => !o)}>
                  {open ? "Hide security details" : "Security details"}
                </button>
              </div>
              {open && <SecurityDetailsPanel security={security} block={block} />}
            </>
          ) : (
            <span className="small muted">Per-stage telemetry is only returned with live answers (not stored in history).</span>
          )}
        </footer>
      )}
    </article>
    </div>
  );
}
