import { useCallback } from "react";
import { conversationService } from "../models/services/conversationService";
import type { ConversationOut } from "../models/types";
import { useAction, useAsync } from "./useAsync";

export function useConversations() {
  const list = useAsync((_signal) => conversationService.list(100, 0), []);
  const action = useAction();

  const rename = useCallback(async (c: ConversationOut, title: string) => {
    const ok = await action.run(() => conversationService.rename(c.id, title));
    if (ok.ok) list.reload();
  }, [action, list]);

  const remove = useCallback(async (c: ConversationOut) => {
    await action.run(() => conversationService.remove(c.id));
    list.reload();
  }, [action, list]);

  return {
    conversations: list.data?.items ?? [],
    loading: list.loading,
    error: list.error ?? action.error,
    reload: list.reload,
    rename,
    remove,
  };
}
