import type { ConversationOut } from "../../../models/types";
import { Icon } from "../common/Icon";

/** Titles are user-set (never derived from encrypted content); fall back to the start time. */
export function conversationLabel(c: ConversationOut): string {
  if (c.title) return c.title;
  const d = new Date(c.created_at);
  return Number.isNaN(d.getTime()) ? "Conversation"
    : `Chat · ${d.toLocaleDateString([], { day: "numeric", month: "short" })}, ${d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`;
}

function when(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const today = new Date();
  return d.toDateString() === today.toDateString()
    ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
    : d.toLocaleDateString([], { day: "numeric", month: "short" });
}

export function ConversationList({ conversations, activeId, onSelect, onNew, onDelete, loading }: {
  conversations: ConversationOut[];
  activeId: string | null;
  onSelect: (id: string) => void;
  onNew: () => void;
  onDelete: (c: ConversationOut) => void;
  loading: boolean;
}) {
  return (
    <aside className="conv-list" aria-label="Conversations">
      <div className="conv-head">
        <h2>Conversations</h2>
        <span className="conv-count">{conversations.length}</span>
      </div>
      <button type="button" className="btn btn-primary btn-block" onClick={onNew}><Icon name="plus" size={16} /> New conversation</button>
      {loading && conversations.length === 0 && <div className="muted small pad">Loading…</div>}
      {!loading && conversations.length === 0 && <div className="muted small pad">No conversations yet.</div>}
      <ul>
        {conversations.map((c) => (
          <li key={c.id} className={c.id === activeId ? "conv conv-active" : "conv"}>
            <button type="button" className="conv-open" onClick={() => onSelect(c.id)} aria-current={c.id === activeId ? "page" : undefined}>
              <span className="conv-title" lang="el">{conversationLabel(c)}</span>
              <span className="conv-meta">{c.message_count} messages · updated {when(c.updated_at)}</span>
            </button>
            <button type="button" className="btn-icon conv-del" aria-label={`Delete conversation ${c.title ?? ""}`}
              onClick={() => { if (window.confirm("Delete this conversation? This cannot be undone.")) onDelete(c); }}>
              <Icon name="trash" size={15} />
            </button>
          </li>
        ))}
      </ul>
    </aside>
  );
}
