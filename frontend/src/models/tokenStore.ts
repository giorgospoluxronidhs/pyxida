import type { User } from "./types";

/**
 * In-memory session store. The access token lives ONLY in this module's
 * closure: never in localStorage/sessionStorage/cookies, so a page reload
 * drops it and the app re-acquires one through the HttpOnly refresh cookie.
 */
export type AuthStatus = "loading" | "authenticated" | "anonymous";

export interface AuthSnapshot {
  status: AuthStatus;
  user: User | null;
  /** Set when the session ended unexpectedly (expired / revoked). */
  notice: string | null;
}

let accessToken: string | null = null;
let snapshot: AuthSnapshot = { status: "loading", user: null, notice: null };
const listeners = new Set<() => void>();

function emit(): void {
  for (const l of listeners) l();
}

export const tokenStore = {
  getToken(): string | null {
    return accessToken;
  },
  getSnapshot(): AuthSnapshot {
    return snapshot;
  },
  subscribe(listener: () => void): () => void {
    listeners.add(listener);
    return () => listeners.delete(listener);
  },
  setSession(token: string, user: User): void {
    accessToken = token;
    snapshot = { status: "authenticated", user, notice: null };
    emit();
  },
  setToken(token: string): void {
    accessToken = token;
  },
  updateUser(user: User): void {
    snapshot = { ...snapshot, user };
    emit();
  },
  clear(notice: string | null = null): void {
    accessToken = null;
    snapshot = { status: "anonymous", user: null, notice };
    emit();
  },
};
