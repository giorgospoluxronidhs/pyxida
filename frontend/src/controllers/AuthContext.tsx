import { createContext, useCallback, useMemo, useSyncExternalStore, type ReactNode } from "react";
import { authService } from "../models/services/authService";
import { tokenStore, type AuthSnapshot } from "../models/tokenStore";
import type { DemoAccount, Role, User } from "../models/types";

// Run the bootstrap refresh exactly once per page load, at module level, so
// React StrictMode double-invoked effects cannot trigger two refreshes
// (which the server would treat as refresh-token reuse). DESIGN 9 risk 9.
export const bootstrapPromise = authService.bootstrap();

export interface AuthContextValue extends AuthSnapshot {
  login(username: string, password: string): Promise<User>;
  logout(): Promise<void>;
  logoutAll(): Promise<void>;
  switchTo(account: DemoAccount): Promise<User>;
  hasRole(...roles: Role[]): boolean;
}

export const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const snapshot = useSyncExternalStore(tokenStore.subscribe, tokenStore.getSnapshot, tokenStore.getSnapshot);

  const login = useCallback((u: string, p: string) => authService.login(u, p), []);
  const logout = useCallback(() => authService.logout(), []);
  const logoutAll = useCallback(() => authService.logoutAll(), []);
  const switchTo = useCallback(async (account: DemoAccount) => {
    // End the current session server-side before signing in as another role.
    if (tokenStore.getToken()) await authService.logout();
    return authService.login(account.username, account.password);
  }, []);
  const hasRole = useCallback(
    (...roles: Role[]) => snapshot.user !== null && roles.includes(snapshot.user.role),
    [snapshot.user],
  );

  const value = useMemo<AuthContextValue>(
    () => ({ ...snapshot, login, logout, logoutAll, switchTo, hasRole }),
    [snapshot, login, logout, logoutAll, switchTo, hasRole],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
