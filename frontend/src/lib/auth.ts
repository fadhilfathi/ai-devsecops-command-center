/**
 * Auth client (credential login + dev-login fallback).
 *
 * `login(email, password)` posts to `/api/auth/login`, `devLogin(email)` posts
 * to `/api/auth/dev-login`, and both store the access token in memory +
 * `sessionStorage` (survives a reload, cleared when the tab closes). `api.ts`
 * sends it as `Authorization: Bearer`.
 */
import { useSyncExternalStore } from 'react';

const STORAGE_KEY = 'aicc_access_token';
const REFRESH_STORAGE_KEY = 'aicc_refresh_token';

function readStorage(key: string): string | null {
  try {
    return typeof sessionStorage === 'undefined' ? null : sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeStorage(key: string, value: string | null): void {
  try {
    if (typeof sessionStorage !== 'undefined') {
      if (value) sessionStorage.setItem(key, value);
      else sessionStorage.removeItem(key);
    }
  } catch {
    // sessionStorage unavailable (e.g. private mode) — memory-only fallback.
  }
}

let token: string | null = readStorage(STORAGE_KEY);
let refreshToken: string | null = readStorage(REFRESH_STORAGE_KEY);
// Set when a request 401s after we had a token (or tried the legacy
// header fallback) — tells api.ts to stop retrying the stale
// `x-tenant-id` fallback and tells the app shell to show the login gate.
let authRequired = false;
let refreshInFlight: Promise<boolean> | null = null;
const listeners = new Set<() => void>();

function setSession(nextAccess: string | null, nextRefresh: string | null): void {
  token = nextAccess;
  refreshToken = nextRefresh;
  writeStorage(STORAGE_KEY, nextAccess);
  writeStorage(REFRESH_STORAGE_KEY, nextRefresh);
  for (const listener of listeners) listener();
}

/** Current access token, or null if logged out. */
export function getToken(): string | null {
  return token;
}

/** Current refresh token, or null if unavailable. */
export function getRefreshToken(): string | null {
  return refreshToken;
}

async function readErrorMessage(res: Response, fallback: string): Promise<string> {
  try {
    const err = (await res.json()) as { message?: string };
    if (err?.message) return err.message;
  } catch {
    // ponytail: ignore non-JSON error bodies and keep HTTP status fallback
  }
  return fallback;
}

async function authenticate(path: string, payload: Record<string, string>): Promise<void> {
  const res = await fetch(`/api${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    throw new Error(await readErrorMessage(res, `login failed: HTTP ${res.status}`));
  }
  const body = (await res.json()) as { accessToken: string; refreshToken?: string };
  authRequired = false;
  setSession(body.accessToken, body.refreshToken ?? null);
}

/** Log in with email and password via auth-service. Throws on failure. */
export async function login(email: string, password: string): Promise<void> {
  return authenticate('/auth/login', { email, password });
}

/** Log in via auth-service's dev-login endpoint (dev only). Throws on failure. */
export async function devLogin(email: string): Promise<void> {
  return authenticate('/auth/dev-login', { email });
}

/**
 * Single-flight refresh of the access/refresh token pair.
 * Deduplicates concurrent callers so simultaneous 401s do not race and
 * invalidate the one-time refresh token.
 */
export async function refreshSession(): Promise<boolean> {
  if (!refreshToken) return false;
  if (refreshInFlight) return refreshInFlight;

  const currentRefresh = refreshToken;
  refreshInFlight = (async () => {
    try {
      const res = await fetch('/api/auth/refresh', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ refreshToken: currentRefresh }),
      });
      if (!res.ok) return false;
      const body = (await res.json()) as { accessToken?: string; refreshToken?: string };
      if (!body.accessToken) return false;
      authRequired = false;
      setSession(body.accessToken, body.refreshToken ?? null);
      return true;
    } catch {
      return false;
    }
  })().finally(() => {
    refreshInFlight = null;
  });

  return refreshInFlight;
}

/** Update the current user's password and clear the revoked refresh token. */
export async function changePassword(currentPassword: string, newPassword: string): Promise<void> {
  if (!token) {
    throw new Error('Not authenticated');
  }
  const res = await fetch('/api/auth/password', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({
      ...(currentPassword ? { currentPassword } : {}),
      newPassword,
    }),
  });
  if (!res.ok) {
    throw new Error(await readErrorMessage(res, `password change failed: HTTP ${res.status}`));
  }
  // Backend revokes all refresh tokens on password change; drop the stale one locally.
  setSession(token, null);
}

/** Clear the session — called explicitly (user-initiated logout). */
export function logout(): void {
  authRequired = false;
  setSession(null, null);
}

/**
 * Called by `api.ts` when a request 401s (and refresh fails or is unavailable).
 * Clears the session and sets `authRequired` so the app shell shows the login
 * gate and `api.ts` stops sending the stale `x-tenant-id` fallback.
 */
export function sessionExpired(): void {
  authRequired = true;
  setSession(null, null);
}

/** Whether a request has 401'd since the last successful login. */
export function isAuthRequired(): boolean {
  return authRequired;
}

/** React hook for auth state — used to gate the app and drive the logout button. */
export function useAuth(): {
  token: string | null;
  isAuthenticated: boolean;
  authRequired: boolean;
} {
  const current = useSyncExternalStore((listener) => {
    listeners.add(listener);
    return () => listeners.delete(listener);
  }, getToken);
  return { token: current, isAuthenticated: current !== null, authRequired };
}
