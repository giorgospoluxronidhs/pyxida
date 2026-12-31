import { useCallback, useEffect } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { useAuth } from "../../controllers/useAuth";
import { useChat } from "../../controllers/useChat";
import { useConversations } from "../../controllers/useConversations";
import { ROLE_LABELS, ROLE_SENSITIVITY } from "../../models/constants";
import { ChatInput } from "../components/chat/ChatInput";
import { ConversationList, conversationLabel } from "../components/chat/ConversationList";
import { Icon } from "../components/common/Icon";
import { MessageList } from "../components/chat/MessageList";
import { ErrorBanner } from "../components/common/ErrorBanner";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function ChatPage() {
  const { conversationId: param } = useParams();
  const conversationId = param && UUID_RE.test(param) ? param : null;
  const navigate = useNavigate();
  const { user } = useAuth();
  const conv = useConversations();
  const { reload: reloadConversations } = conv;

  const onCreated = useCallback((id: string) => {
    navigate(`/chat/${id}`, { replace: true });
  }, [navigate]);
  const chat = useChat(conversationId, onCreated);

  // Refresh the sidebar after each completed exchange (titles, counts).
  const itemCount = chat.items.length;
  useEffect(() => {
    if (!chat.sending && itemCount > 0) reloadConversations();
  }, [chat.sending, itemCount, reloadConversations]);

  const active = conv.conversations.find((c) => c.id === conversationId) ?? null;

  return (
    <div className="chat-page">
      <ConversationList conversations={conv.conversations} activeId={conversationId} loading={conv.loading}
        onSelect={(id) => navigate(`/chat/${id}`)} onNew={() => navigate("/chat")}
        onDelete={(c) => {
          void conv.remove(c).then(() => {
            if (c.id === conversationId) navigate("/chat", { replace: true });
          });
        }} />
      <section className="chat-main" aria-label="Chat">
        <header className="chat-head">
          <div className="chat-title">
            <h1 lang="el">{active ? conversationLabel(active) : conversationId ? "Conversation" : "New conversation"}</h1>
            {active && (
              <button type="button" className="btn-icon" aria-label="Rename conversation" title="Rename (PII is redacted)"
                onClick={() => {
                  const t = window.prompt("Conversation title", active.title ?? "");
                  if (t && t.trim()) void conv.rename(active, t.trim());
                }}>
                <Icon name="pencil" size={15} />
              </button>
            )}
          </div>
          {user && (
            <span className="small muted">
              <span className={`role-pill role-${user.role}`}>{ROLE_LABELS[user.role]}</span>
              {" "}retrieval limited to <strong>{ROLE_SENSITIVITY[user.role].join(" + ")}</strong> documents
            </span>
          )}
        </header>
        <ErrorBanner error={conv.error} />
        <ErrorBanner error={chat.error} onDismiss={chat.clearError} />
        <MessageList items={chat.items} sending={chat.sending} loading={chat.loading} onExample={(t) => void chat.send(t)} />
        <ChatInput onSend={chat.send} disabled={chat.sending || chat.loading} />
      </section>
    </div>
  );
}
