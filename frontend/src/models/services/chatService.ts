import { request } from "../apiClient";
import type { ChatResponse } from "../types";

export const chatService = {
  send(message: string, conversationId: string | null, signal?: AbortSignal): Promise<ChatResponse> {
    return request<ChatResponse>("/chat", {
      method: "POST", json: { message, conversation_id: conversationId }, signal,
    });
  },
};
