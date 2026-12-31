import { request } from "../apiClient";
import type { ConversationMessages, ConversationOut, Page } from "../types";

export const conversationService = {
  list(limit = 50, offset = 0): Promise<Page<ConversationOut>> {
    return request<Page<ConversationOut>>("/conversations", { query: { limit, offset } });
  },
  create(title: string | null): Promise<ConversationOut> {
    return request<ConversationOut>("/conversations", { method: "POST", json: { title } });
  },
  get(id: string): Promise<ConversationOut> {
    return request<ConversationOut>(`/conversations/${encodeURIComponent(id)}`);
  },
  rename(id: string, title: string): Promise<ConversationOut> {
    return request<ConversationOut>(`/conversations/${encodeURIComponent(id)}`, { method: "PATCH", json: { title } });
  },
  remove(id: string): Promise<void> {
    return request<void>(`/conversations/${encodeURIComponent(id)}`, { method: "DELETE" });
  },
  messages(id: string): Promise<ConversationMessages> {
    return request<ConversationMessages>(`/conversations/${encodeURIComponent(id)}/messages`);
  },
};
