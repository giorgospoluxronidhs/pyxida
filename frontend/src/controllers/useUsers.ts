import { useCallback, useState } from "react";
import { userService, type UserCreateInput, type UserUpdateInput } from "../models/services/userService";
import type { Role, UserAdmin } from "../models/types";
import { useAction, useAsync } from "./useAsync";

export const USERS_PAGE_SIZE = 25;

export function useUsers() {
  const [role, setRoleState] = useState<Role | "">("");
  const [offset, setOffset] = useState(0);
  const q = useAsync((_s) => userService.list(USERS_PAGE_SIZE, offset, role), [offset, role]);
  const action = useAction();
  const [notice, setNotice] = useState<string | null>(null);
  const { run } = action;
  const { reload } = q;

  const perform = useCallback(async <R,>(fn: () => Promise<R>, okMessage: (r: R) => string): Promise<boolean> => {
    setNotice(null);
    const r = await run(fn);
    if (r.ok) {
      setNotice(okMessage(r.value));
      reload();
    }
    return r.ok;
  }, [run, reload]);

  const create = useCallback((input: UserCreateInput) =>
    perform(() => userService.create(input), (u) => `User "${u.username}" created.`), [perform]);

  const update = useCallback((u: UserAdmin, input: UserUpdateInput) =>
    perform(() => userService.update(u.id, input),
      (r) => `User "${r.username}" updated.${input.role !== undefined || input.is_active !== undefined ? " Their existing sessions were invalidated." : ""}`),
  [perform]);

  const unlock = useCallback((u: UserAdmin) =>
    perform(() => userService.unlock(u.id), () => `"${u.username}" unlocked (failed-login counter cleared).`), [perform]);

  const revokeSessions = useCallback((u: UserAdmin) =>
    perform(() => userService.revokeSessions(u.id), () => `All sessions of "${u.username}" revoked.`), [perform]);

  const setRole = (r: Role | "") => {
    setOffset(0);
    setRoleState(r);
  };

  return {
    page: q.data, loading: q.loading, error: q.error, role, setRole, offset, setOffset,
    create, update, unlock, revokeSessions, pending: action.pending, actionError: action.error, notice,
  };
}
