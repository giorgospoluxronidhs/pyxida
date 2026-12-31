import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError } from "../models/apiClient";
import { chatService } from "../models/services/chatService";
import { conversationService } from "../models/services/conversationService";
import type { BlockInfo, ChatStatus, MessageOut, SecurityTelemetry } from "../models/types";
import { toApiError } from "./useAsync";

export interface ChatItem {
  message: MessageOut;
  /** Telemetry is only returned with the live POST /chat response; history has none. */
  security: SecurityTelemetry | null;
  block: BlockInfo | null;
  pending?: boolean;
}

interface TelemetryEntry { security: SecurityTelemetry; block: BlockInfo | null }

// Per-tab, in-memory only: telemetry of answers produced in this session, so
// switching conversations back and forth keeps the security panels.
const telemetryByMessage = new Map<string, TelemetryEntry>();

function fromHistory(m: MessageOut): ChatItem {
  const t = telemetryByMessage.get(m.id);
  return { message: m, security: t?.security ?? null, block: t?.block ?? null };
}

export function useChat(conversationId: string | null, onConversationCreated: (id: string) => void) {
  const [items, setItems] = useState<ChatItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [lastStatus, setLastStatus] = useState<ChatStatus | null>(null);
  const adoptedRef = useRef<string | null>(null);

  useEffect(() => {
    setError(null);
    if (conversationId === null) {
      adoptedRef.current = null;
      setItems([]);
      return;
    }
    if (adoptedRef.current === conversationId) return; // created by our own send(); state already current
    adoptedRef.current = conversationId;
    let alive = true;
    setLoading(true);
    setItems([]);
    conversationService.messages(conversationId)
      .then((res) => {
        if (alive) setItems(res.items.map(fromHistory));
      })
      .catch((err: unknown) => {
        if (alive) setError(toApiError(err));
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [conversationId]);

  const send = useCallback(async (text: string): Promise<boolean> => {
    const trimmed = text.trim();
    if (!trimmed || sending) return false;
    setSending(true);
    setError(null);
    const tempId = `pending-${Date.now()}`;
    const optimistic: ChatItem = {
      message: {
        id: tempId, role: "user", content: trimmed, blocked: false, threat_category: null, status: null,
        pii_redactions: 0, sources: [], request_id: null, created_at: new Date().toISOString(), integrity_ok: true,
      },
      security: null, block: null, pending: true,
    };
    setItems((prev) => [...prev, optimistic]);
    try {
      const res = await chatService.send(trimmed, conversationId);
      telemetryByMessage.set(res.assistant_message.id, { security: res.security, block: res.block });
      telemetryByMessage.set(res.user_message.id, { security: res.security, block: res.block });
      setItems((prev) => [
        ...prev.filter((i) => i.message.id !== tempId),
        // The server returns the stored (PII-redacted) user text; show that, not what was typed.
        { message: res.user_message, security: res.security, block: res.block },
        { message: res.assistant_message, security: res.security, block: res.block },
      ]);
      setLastStatus(res.status);
      if (conversationId === null || conversationId !== res.conversation_id) {
        adoptedRef.current = res.conversation_id;
        onConversationCreated(res.conversation_id);
      }
      return true;
    } catch (err) {
      setItems((prev) => prev.filter((i) => i.message.id !== tempId));
      setError(toApiError(err));
      return false;
    } finally {
      setSending(false);
    }
  }, [conversationId, onConversationCreated, sending]);

  return { items, loading, sending, error, lastStatus, send, clearError: () => setError(null) };
}
