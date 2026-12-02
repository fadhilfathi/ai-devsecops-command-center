import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { devLogin, getToken, login, logout } from './auth';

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
  });
});
