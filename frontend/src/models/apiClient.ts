import { API_BASE, CSRF_COOKIE_NAME, CSRF_HEADER_NAME, REFRESH_LOCK_NAME } from "./constants";
import { tokenStore } from "./tokenStore";
import type { ErrorEnvelope, TokenResponse } from "./types";

/** Error carrying the server's error envelope (DESIGN 5.1). */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string | null;
  readonly details: unknown;
  readonly retryAfterS: number | null;

  constructor(status: number, code: string, message: string, requestId: string | null, details: unknown, retryAfterS: number | null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
    this.details = details;
    this.retryAfterS = retryAfterS;
  }
}

const GENERIC_MESSAGES: Record<number, string> = {
  0: "The server could not be reached. Check your connection and try again.",
  413: "The request is too large.",
  429: "Too many requests. Please wait and try again.",
  502: "The service is temporarily unavailable.",
  503: "The service is temporarily unavailable.",
  504: "The service did not respond in time.",
};

export function readCookie(name: string): string | null {
  for (const part of document.cookie.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    if (part.slice(0, eq).trim() === name) {
      try {
        return decodeURIComponent(part.slice(eq + 1).trim());
      } catch {
        return null;
      }
    }
  }
  return null;
}

async function toApiError(res: Response): Promise<ApiError> {
  const retryRaw = res.headers.get("Retry-After");
  const retryAfter = retryRaw !== null && /^\d+$/.test(retryRaw) ? Number(retryRaw) : null;
  const headerRequestId = res.headers.get("X-Request-ID");
  try {
    const body = (await res.json()) as Partial<ErrorEnvelope>;
    if (body && typeof body === "object" && body.error && typeof body.error.code === "string") {
      return new ApiError(res.status, body.error.code, String(body.error.message ?? "Request failed."),
        body.error.request_id ?? headerRequestId, body.error.details ?? null, retryAfter);
    }
  } catch {
    /* non-JSON body: fall through */
  }
  return new ApiError(res.status, `http_${res.status}`, GENERIC_MESSAGES[res.status] ?? `Request failed (HTTP ${res.status}).`,
    headerRequestId, null, retryAfter);
}

function networkError(): ApiError {
  return new ApiError(0, "network_error", GENERIC_MESSAGES[0] ?? "Network error.", null, null, null);
}

// ---------------------------------------------------------------------------
// Refresh: single-flight inside the tab (shared promise) AND across tabs
// (Web Locks), because the server rotates the refresh token and treats reuse
// of an old one as theft (family revocation). See DESIGN 9 risk 9.
// ---------------------------------------------------------------------------
let refreshInFlight: Promise<TokenResponse | null> | null = null;

async function refreshRequest(): Promise<TokenResponse | null> {
  // Read the CSRF cookie inside the lock: a previous holder may have rotated it.
  const csrf = readCookie(CSRF_COOKIE_NAME);
  if (!csrf) return null; // no session cookie pair: nothing to refresh
  let res: Response;
  try {
    res = await fetch(`${API_BASE}/auth/refresh`, {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: { Accept: "application/json", [CSRF_HEADER_NAME]: csrf },
    });
  } catch {
    throw networkError();
  }
  if (res.ok) return (await res.json()) as TokenResponse;
  if (res.status === 401 || res.status === 403) return null;
  throw await toApiError(res);
}

function withRefreshLock<T>(fn: () => Promise<T>): Promise<T> {
  const locks = typeof navigator !== "undefined" ? navigator.locks : undefined;
  if (locks && typeof locks.request === "function") {
    return locks.request(REFRESH_LOCK_NAME, { mode: "exclusive" }, () => fn()) as Promise<T>;
  }
  return fn();
}

/**
 * Obtain a fresh access token through the HttpOnly refresh cookie.
 * Resolves to null (and clears the session) when the refresh is refused.
 */
export function refreshSession(notice: string | null = null): Promise<TokenResponse | null> {
  if (!refreshInFlight) {
    refreshInFlight = withRefreshLock(refreshRequest)
      .then((tr) => {
        if (tr) tokenStore.setSession(tr.access_token, tr.user);
        else tokenStore.clear(notice);
        return tr;
      })
      .finally(() => {
        refreshInFlight = null;
      });
  }
  return refreshInFlight;
}

// ---------------------------------------------------------------------------
// Generic request
// ---------------------------------------------------------------------------
export type Query = Record<string, string | number | boolean | null | undefined>;

export interface RequestOptions {
  method?: "GET" | "POST" | "PATCH" | "DELETE";
  query?: Query;
  json?: unknown;
  form?: FormData;
  /**
   * true (default): send the bearer and apply the refresh/retry policy.
   * "optional": send the bearer if one is held, without refresh/retry.
   * false: never send the bearer.
   */
  auth?: boolean | "optional";
  /** Attach X-CSRF-Token from the sa_csrf cookie (cookie-authenticated endpoints). */
  csrf?: boolean;
  signal?: AbortSignal;
}

function buildUrl(path: string, query?: Query): string {
  let url = `${API_BASE}${path}`;
  if (query) {
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(query)) {
      if (v !== undefined && v !== null && v !== "") params.set(k, String(v));
    }
    const qs = params.toString();
    if (qs) url += `?${qs}`;
  }
  return url;
}

async function send(path: string, opts: RequestOptions): Promise<Response> {
  const headers: Record<string, string> = { Accept: "application/json" };
  let body: BodyInit | undefined;
  if (opts.json !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(opts.json);
  } else if (opts.form) {
    body = opts.form; // browser sets multipart boundary
  }
  const token = tokenStore.getToken();
  if (opts.auth !== false && token) headers.Authorization = `Bearer ${token}`;
  if (opts.csrf) {
    const csrf = readCookie(CSRF_COOKIE_NAME);
    if (csrf) headers[CSRF_HEADER_NAME] = csrf;
  }
  try {
    return await fetch(buildUrl(path, opts.query), {
      method: opts.method ?? "GET",
      headers,
      body,
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      signal: opts.signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") throw err;
    throw networkError();
  }
}

const SESSION_ENDED = "Your session has ended. Please sign in again.";

export async function request<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const useAuth = opts.auth === undefined || opts.auth === true;
  if (useAuth && !tokenStore.getToken()) {
    await refreshSession(SESSION_ENDED);
    if (!tokenStore.getToken()) throw new ApiError(401, "not_authenticated", SESSION_ENDED, null, null, null);
  }

  let res = await send(path, opts);
  if (res.status === 401 && useAuth) {
    const err = await toApiError(res);
    if (err.code !== "token_expired") {
      // token_invalid / token_revoked / not_authenticated: the server ended the session
      tokenStore.clear(SESSION_ENDED);
      throw err;
    }
    const refreshed = await refreshSession(SESSION_ENDED);
    if (!refreshed) throw err;
    res = await send(path, opts); // retry exactly once
    if (res.status === 401) {
      const err2 = await toApiError(res);
      tokenStore.clear(SESSION_ENDED);
      throw err2;
    }
  }
  if (!res.ok) throw await toApiError(res);
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  return (text ? JSON.parse(text) : undefined) as T;
}
