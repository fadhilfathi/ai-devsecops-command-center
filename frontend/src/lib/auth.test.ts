import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  changePassword,
  devLogin,
  getRefreshToken,
  getToken,
  login,
  logout,
  refreshSession,
  sessionExpired,
} from './auth';

beforeEach(() => {
  logout();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('auth', () => {
  it('login posts credentials to /api/auth/login and stores the token', async () => {
    const fetchSpy = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ accessToken: 'token-123' }),
    });
    vi.stubGlobal('fetch', fetchSpy);

    await login('admin@aicc.local', 's3cr3t');

    expect(fetchSpy).toHaveBeenCalledWith(
      '/api/auth/login',
      expect.objectContaining({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'admin@aicc.local', password: 's3cr3t' }),
      }),
    );
    expect(getToken()).toBe('token-123');
  });

  it('throws the JSON error message on failed login and leaves token null', async () => {
    const fetchSpy = vi.fn().mockResolvedValue({
      ok: false,
      status: 401,
      json: async () => ({ message: 'Invalid credentials' }),
    });
    vi.stubGlobal('fetch', fetchSpy);

    await expect(login('nobody@aicc.local', 'wrong')).rejects.toThrow('Invalid credentials');
    expect(getToken()).toBeNull();
  });

  it('falls back to HTTP status when failed login has no JSON body', async () => {
    const fetchSpy = vi.fn().mockResolvedValue({
      ok: false,
      status: 401,
      json: async () => {
        throw new SyntaxError('Unexpected end of JSON input');
      },
    });
    vi.stubGlobal('fetch', fetchSpy);

    await expect(login('nobody@aicc.local', 'wrong')).rejects.toThrow('login failed: HTTP 401');
    expect(getToken()).toBeNull();
  });

  it('devLogin posts email to /api/auth/dev-login and stores the token', async () => {
    const fetchSpy = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ accessToken: 'dev-token-789' }),
    });
    vi.stubGlobal('fetch', fetchSpy);

    await devLogin('admin@aicc.local');

    expect(fetchSpy).toHaveBeenCalledWith(
      '/api/auth/dev-login',
      expect.objectContaining({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'admin@aicc.local' }),
      }),
    );
    expect(getToken()).toBe('dev-token-789');
  });

  it('logout clears the token', async () => {
    const fetchSpy = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ accessToken: 'token-456' }),
    });
    vi.stubGlobal('fetch', fetchSpy);

    await login('admin@aicc.local', 's3cr3t');
    expect(getToken()).toBe('token-456');

    logout();
    expect(getToken()).toBeNull();
    expect(getRefreshToken()).toBeNull();
  });

  it('stores refreshToken on authenticate and clears both on logout and sessionExpired', async () => {
    const fetchSpy = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ accessToken: 'acc-1', refreshToken: 'ref-1' }),
    });
    vi.stubGlobal('fetch', fetchSpy);

    await login('admin@aicc.local', 's3cr3t');
    expect(getToken()).toBe('acc-1');
    expect(getRefreshToken()).toBe('ref-1');

    sessionExpired();
    expect(getToken()).toBeNull();
    expect(getRefreshToken()).toBeNull();
  });

  it('refreshSession rotates the token pair and returns true', async () => {
    const fetchSpy = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ accessToken: 'acc-1', refreshToken: 'ref-1' }),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ accessToken: 'acc-2', refreshToken: 'ref-2' }),
      });
    vi.stubGlobal('fetch', fetchSpy);

    await login('admin@aicc.local', 's3cr3t');
    const ok = await refreshSession();

    expect(ok).toBe(true);
    expect(getToken()).toBe('acc-2');
    expect(getRefreshToken()).toBe('ref-2');
    expect(fetchSpy).toHaveBeenLastCalledWith(
      '/api/auth/refresh',
      expect.objectContaining({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ refreshToken: 'ref-1' }),
      }),
    );
  });

  it('refreshSession deduplicates concurrent calls (single-flight)', async () => {
    let resolveRefresh!: (value: unknown) => void;
    const refreshPromise = new Promise((resolve) => {
      resolveRefresh = resolve;
    });
    const fetchSpy = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ accessToken: 'acc-1', refreshToken: 'ref-1' }),
      })
      .mockReturnValueOnce(refreshPromise);
    vi.stubGlobal('fetch', fetchSpy);

    await login('admin@aicc.local', 's3cr3t');

    const p1 = refreshSession();
    const p2 = refreshSession();
    resolveRefresh({
      ok: true,
      json: async () => ({ accessToken: 'acc-2', refreshToken: 'ref-2' }),
    });

    const [r1, r2] = await Promise.all([p1, p2]);
    expect(r1).toBe(true);
    expect(r2).toBe(true);
    expect(fetchSpy).toHaveBeenCalledTimes(2);
    expect(getToken()).toBe('acc-2');
    expect(getRefreshToken()).toBe('ref-2');
  });

  it('refreshSession returns false on failure or when no refreshToken exists', async () => {
    expect(await refreshSession()).toBe(false);

    const fetchSpy = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ accessToken: 'acc-1', refreshToken: 'ref-1' }),
      })
      .mockResolvedValueOnce({ ok: false, status: 401 });
    vi.stubGlobal('fetch', fetchSpy);

    await login('admin@aicc.local', 's3cr3t');
    expect(await refreshSession()).toBe(false);
  });

  it('changePassword sends Bearer token, clears refreshToken on success, and omits empty currentPassword', async () => {
    const fetchSpy = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ accessToken: 'acc-1', refreshToken: 'ref-1' }),
      })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ ok: true }) })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ ok: true }) });
    vi.stubGlobal('fetch', fetchSpy);

    await login('admin@aicc.local', 's3cr3t');
    await changePassword('old-password-1', 'new-password-123');

    expect(fetchSpy).toHaveBeenNthCalledWith(
      2,
      '/api/auth/password',
      expect.objectContaining({
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: 'Bearer acc-1',
        },
        body: JSON.stringify({
          currentPassword: 'old-password-1',
          newPassword: 'new-password-123',
        }),
      }),
    );
    expect(getToken()).toBe('acc-1');
    expect(getRefreshToken()).toBeNull();

    await changePassword('', 'another-password-123');
    expect(fetchSpy).toHaveBeenNthCalledWith(
      3,
      '/api/auth/password',
      expect.objectContaining({
        body: JSON.stringify({ newPassword: 'another-password-123' }),
      }),
    );
  });

  it('changePassword propagates error message from JSON response', async () => {
    const fetchSpy = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ accessToken: 'acc-1', refreshToken: 'ref-1' }),
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 400,
        json: async () => ({ message: 'Current password is incorrect' }),
      });
    vi.stubGlobal('fetch', fetchSpy);

    await login('admin@aicc.local', 's3cr3t');
    await expect(changePassword('wrong', 'new-password-123')).rejects.toThrow(
      'Current password is incorrect',
    );
    expect(getRefreshToken()).toBe('ref-1');
  });
});
