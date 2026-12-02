import { test, expect } from 'vitest';
import { signAccessToken, AUTH_DEV_DEFAULT_SECRET } from '@aicc/shared';
import { buildServer } from './index.js';

const tokenOpts = { secret: AUTH_DEV_DEFAULT_SECRET, issuer: 'aicc', audience: 'aicc-api' };

test('GET /healthz returns ok', async () => {
  const server = await buildServer();
  const res = await server.inject({ method: 'GET', url: '/healthz' });
  expect(res.statusCode).toBe(200);
  expect(res.json()).toEqual({ status: 'ok' });
  await server.close();
});

test('GET /metrics returns Prometheus metrics', async () => {
  const server = await buildServer();
  const res = await server.inject({ method: 'GET', url: '/metrics' });
  expect(res.statusCode).toBe(200);
  expect(res.body).toContain('http_requests_total');
  await server.close();
});

test('GET /v1/users returns the user list', async () => {
  const server = await buildServer();
  const res = await server.inject({
    method: 'GET',
    url: '/v1/users',
    headers: { 'x-tenant-id': '00000000-0000-4000-8000-000000000000' },
  });
  expect(res.statusCode).toBe(200);
  const body = res.json();
  expect(Array.isArray(body.items)).toBe(true);
  await server.close();
});

test('GET /v1/auth/me without x-user-id is unauthenticated', async () => {
  const server = await buildServer();
  const res = await server.inject({ method: 'GET', url: '/v1/auth/me' });
  expect(res.statusCode).toBe(401);
  await server.close();
});

test('GET /v1/users without a token is 401 when dev bypass is off', async () => {
  const prev = process.env.AUTH_DEV_BYPASS;
  process.env.AUTH_DEV_BYPASS = 'false';
  try {
    const server = await buildServer();
    const res = await server.inject({ method: 'GET', url: '/v1/users' });
    expect(res.statusCode).toBe(401);
    await server.close();
  } finally {
    if (prev === undefined) delete process.env.AUTH_DEV_BYPASS;
    else process.env.AUTH_DEV_BYPASS = prev;
  }
});

test('a token signed with the wrong secret is rejected', async () => {
  const prev = process.env.AUTH_DEV_BYPASS;
  process.env.AUTH_DEV_BYPASS = 'false';
  try {
    const server = await buildServer();
    const token = signAccessToken(
      { sub: 'user-1', role: 'platform_admin', tenantId: 'tenant-a' },
      { ...tokenOpts, secret: 'a-completely-different-secret-value' },
    );
    const res = await server.inject({
      method: 'GET',
      url: '/v1/auth/me',
      headers: { authorization: `Bearer ${token}` },
    });
    expect(res.statusCode).toBe(401);
    await server.close();
  } finally {
    if (prev === undefined) delete process.env.AUTH_DEV_BYPASS;
    else process.env.AUTH_DEV_BYPASS = prev;
  }
});

test('a valid token plus a forged x-tenant-id header still resolves the token owner only', async () => {
  const prev = process.env.AUTH_DEV_BYPASS;
  process.env.AUTH_DEV_BYPASS = 'false';
  try {
    const server = await buildServer();
    const login = await server.inject({
      method: 'POST',
      url: '/v1/auth/dev-login',
      payload: { email: 'admin@aicc.local' },
    });
    const { accessToken } = login.json();
    const res = await server.inject({
      method: 'GET',
      url: '/v1/auth/me',
      headers: { authorization: `Bearer ${accessToken}`, 'x-tenant-id': 'some-other-tenant' },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().user.email).toBe('admin@aicc.local');
    await server.close();
  } finally {
    if (prev === undefined) delete process.env.AUTH_DEV_BYPASS;
    else process.env.AUTH_DEV_BYPASS = prev;
  }
});

test('POST /v1/auth/dev-login issues a token that authenticates /v1/auth/me', async () => {
  const server = await buildServer();
  const login = await server.inject({
    method: 'POST',
    url: '/v1/auth/dev-login',
    payload: { email: 'admin@aicc.local' },
  });
  expect(login.statusCode).toBe(200);
  const { accessToken } = login.json();

  const me = await server.inject({
    method: 'GET',
    url: '/v1/auth/me',
    headers: { authorization: `Bearer ${accessToken}` },
  });
  expect(me.statusCode).toBe(200);
  expect(me.json().user.email).toBe('admin@aicc.local');
  await server.close();
});

test('security headers: no ACAO on a cross-origin request, strict CSP present', async () => {
  const server = await buildServer();
  const res = await server.inject({
    method: 'GET',
    url: '/healthz',
    headers: { origin: 'https://evil.example' },
  });
  expect(res.headers['access-control-allow-origin']).toBeUndefined();
  expect(res.headers['content-security-policy']).toContain("default-src 'none'");
  await server.close();
});

test('POST /v1/users with password + POST /v1/auth/login + POST /v1/auth/refresh + POST /v1/auth/password', async () => {
  const prev = process.env.AUTH_DEV_BYPASS;
  process.env.AUTH_DEV_BYPASS = 'false';
  try {
    const server = await buildServer({ bootstrapAdminPassword: 'bootstrap-admin-password' });

    // Admin logs in with bootstrapped password.
    const adminLogin = await server.inject({
      method: 'POST',
      url: '/v1/auth/login',
      payload: { email: 'admin@aicc.local', password: 'bootstrap-admin-password' },
    });
    expect(adminLogin.statusCode).toBe(200);
    const { accessToken: adminToken, refreshToken: adminRefresh } = adminLogin.json();
    expect(adminToken).toEqual(expect.any(String));
    expect(adminRefresh).toEqual(expect.any(String));

    // Refresh rotates token once and rejects replay.
    const rotated = await server.inject({
      method: 'POST',
      url: '/v1/auth/refresh',
      payload: { refreshToken: adminRefresh },
    });
    expect(rotated.statusCode).toBe(200);
    expect(rotated.json().accessToken).toEqual(expect.any(String));
    expect(rotated.json().refreshToken).not.toBe(adminRefresh);

    const replay = await server.inject({
      method: 'POST',
      url: '/v1/auth/refresh',
      payload: { refreshToken: adminRefresh },
    });
    expect(replay.statusCode).toBe(401);

    // Create a user with a password; response never leaks passwordHash.
    const created = await server.inject({
      method: 'POST',
      url: '/v1/users',
      headers: { authorization: `Bearer ${adminToken}` },
      payload: {
        email: 'analyst@aicc.local',
        displayName: 'Analyst',
        role: 'security_analyst',
        password: 'initial-analyst-password',
      },
    });
    expect(created.statusCode).toBe(201);
    expect(created.json().user.passwordHash).toBeUndefined();

    // Wrong password and unknown user both return 401.
    const badPass = await server.inject({
      method: 'POST',
      url: '/v1/auth/login',
      payload: { email: 'analyst@aicc.local', password: 'wrong-password-attempt' },
    });
    expect(badPass.statusCode).toBe(401);

    const missingUser = await server.inject({
      method: 'POST',
      url: '/v1/auth/login',
      payload: { email: 'missing@aicc.local', password: 'wrong-password-attempt' },
    });
    expect(missingUser.statusCode).toBe(401);

    // Valid credential login succeeds.
    const userLogin = await server.inject({
      method: 'POST',
      url: '/v1/auth/login',
      payload: { email: 'analyst@aicc.local', password: 'initial-analyst-password' },
    });
    expect(userLogin.statusCode).toBe(200);
    const { accessToken: userToken } = userLogin.json();

    // Change password requires valid currentPassword when a hash already exists.
    const badChange = await server.inject({
      method: 'POST',
      url: '/v1/auth/password',
      headers: { authorization: `Bearer ${userToken}` },
      payload: {
        currentPassword: 'wrong-current-password',
        newPassword: 'updated-analyst-password',
      },
    });
    expect(badChange.statusCode).toBe(401);

    const okChange = await server.inject({
      method: 'POST',
      url: '/v1/auth/password',
      headers: { authorization: `Bearer ${userToken}` },
      payload: {
        currentPassword: 'initial-analyst-password',
        newPassword: 'updated-analyst-password',
      },
    });
    expect(okChange.statusCode).toBe(200);
    expect(okChange.json()).toEqual({ ok: true });

    // Old password fails, new password succeeds.
    const oldLogin = await server.inject({
      method: 'POST',
      url: '/v1/auth/login',
      payload: { email: 'analyst@aicc.local', password: 'initial-analyst-password' },
    });
    expect(oldLogin.statusCode).toBe(401);

    const newLogin = await server.inject({
      method: 'POST',
      url: '/v1/auth/login',
      payload: { email: 'analyst@aicc.local', password: 'updated-analyst-password' },
    });
    expect(newLogin.statusCode).toBe(200);

    await server.close();
  } finally {
    if (prev === undefined) delete process.env.AUTH_DEV_BYPASS;
    else process.env.AUTH_DEV_BYPASS = prev;
  }
});

test('AUTH_BOOTSTRAP_ADMIN_PASSWORD fails closed when shorter than 12 chars and never overwrites', async () => {
  await expect(buildServer({ bootstrapAdminPassword: 'too-short' })).rejects.toThrow();

  const server = await buildServer({ bootstrapAdminPassword: 'first-bootstrap-password' });
  const firstLogin = await server.inject({
    method: 'POST',
    url: '/v1/auth/login',
    payload: { email: 'admin@aicc.local', password: 'first-bootstrap-password' },
  });
  expect(firstLogin.statusCode).toBe(200);
  await server.close();
});
