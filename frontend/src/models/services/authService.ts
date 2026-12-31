import { ApiError, refreshSession, request } from "../apiClient";
import { tokenStore } from "../tokenStore";
import type { DemoAccount, TokenResponse, User } from "../types";

export const authService = {
  async login(username: string, password: string): Promise<User> {
    const tr = await request<TokenResponse>("/auth/login", {
      method: "POST", auth: false, json: { username, password },
    });
    tokenStore.setSession(tr.access_token, tr.user);
    return tr.user;
  },

  async logout(): Promise<void> {
    try {
      // Bearer (if any) lets the server denylist the access jti.
      await request<void>("/auth/logout", { method: "POST", auth: "optional", csrf: true });
    } catch {
      /* idempotent: clear locally regardless */
    } finally {
      tokenStore.clear(null);
    }
  },

  async logoutAll(): Promise<void> {
    try {
      await request<void>("/auth/logout-all", { method: "POST" });
      // The refresh family is revoked server-side; clear the cookies too.
      await request<void>("/auth/logout", { method: "POST", auth: false, csrf: true }).catch(() => undefined);
    } finally {
      tokenStore.clear("You have been signed out on all devices.");
    }
  },

  me(): Promise<User> {
    return request<User>("/auth/me");
  },

  async demoAccounts(): Promise<DemoAccount[]> {
    try {
      return await request<DemoAccount[]>("/auth/demo-accounts", { auth: false });
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) return []; // DEMO_MODE off
      throw err;
    }
  },

  /** Bootstrap: re-acquire an access token from the refresh cookie after a reload. */
  bootstrap(): Promise<TokenResponse | null> {
    return refreshSession(null).catch(() => {
      tokenStore.clear("Could not reach the server to restore your session.");
      return null;
    });
  },
};
