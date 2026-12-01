import { afterEach, beforeEach, test, expect } from 'vitest';
import { signAccessToken, AUTH_DEV_DEFAULT_SECRET } from '@aicc/shared';
import { CryptoConfigError, generateKey } from '@aicc/shared/crypto';
import { buildServer } from './index.js';

const tokenOpts = { secret: AUTH_DEV_DEFAULT_SECRET, issuer: 'aicc', audience: 'aicc-api' };
const TEST_CREDENTIAL_KEYS = `v1:${generateKey()}`;

let prevCredentialKeys: string | undefined;
let prevAllowPlaintext: string | undefined;

beforeEach(() => {
  prevCredentialKeys = process.env.AICC_CREDENTIAL_KEYS;
  prevAllowPlaintext = process.env.AICC_ALLOW_PLAINTEXT_CREDENTIALS;
  process.env.AICC_CREDENTIAL_KEYS = TEST_CREDENTIAL_KEYS;
  delete process.env.AICC_ALLOW_PLAINTEXT_CREDENTIALS;
});

afterEach(() => {
  if (prevCredentialKeys === undefined) delete process.env.AICC_CREDENTIAL_KEYS;
  else process.env.AICC_CREDENTIAL_KEYS = prevCredentialKeys;
  if (prevAllowPlaintext === undefined) delete process.env.AICC_ALLOW_PLAINTEXT_CREDENTIALS;
  else process.env.AICC_ALLOW_PLAINTEXT_CREDENTIALS = prevAllowPlaintext;
});

test('buildServer refuses to boot when AICC_CREDENTIAL_KEYS is unset without opt-in', async () => {
  delete process.env.AICC_CREDENTIAL_KEYS;
  await expect(buildServer()).rejects.toThrow(CryptoConfigError);
});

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

test('GET /v1/kubernetes/providers lists available providers', async () => {
  const server = await buildServer();
  const res = await server.inject({ method: 'GET', url: '/v1/kubernetes/providers' });
  expect(res.statusCode).toBe(200);
  const body = res.json();
  expect(Array.isArray(body.items)).toBe(true);
  await server.close();
});

test('GET /v1/kubernetes/clusters without x-tenant-id is rejected', async () => {
  const server = await buildServer();
  const res = await server.inject({ method: 'GET', url: '/v1/kubernetes/clusters' });
  expect(res.statusCode).toBe(400);
  await server.close();
});

test('GET /v1/kubernetes/providers without a token is 401 when dev bypass is off', async () => {
  const prev = process.env.AUTH_DEV_BYPASS;
  process.env.AUTH_DEV_BYPASS = 'false';
  try {
    const server = await buildServer();
    const res = await server.inject({ method: 'GET', url: '/v1/kubernetes/providers' });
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
      url: '/v1/kubernetes/clusters',
      headers: { authorization: `Bearer ${token}` },
    });
    expect(res.statusCode).toBe(401);
    await server.close();
  } finally {
    if (prev === undefined) delete process.env.AUTH_DEV_BYPASS;
    else process.env.AUTH_DEV_BYPASS = prev;
  }
});

test('a token for tenant A plus a forged x-tenant-id header still only sees tenant A data', async () => {
  const prev = process.env.AUTH_DEV_BYPASS;
  process.env.AUTH_DEV_BYPASS = 'false';
  try {
    const server = await buildServer();
    const tokenA = signAccessToken(
      { sub: 'user-a', role: 'platform_admin', tenantId: 'tenant-a' },
      tokenOpts,
    );
    const res = await server.inject({
      method: 'GET',
      url: '/v1/kubernetes/clusters',
      headers: { authorization: `Bearer ${tokenA}`, 'x-tenant-id': 'tenant-b' },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.items.every((c: { tenantId: string }) => c.tenantId === 'tenant-a')).toBe(true);
    await server.close();
  } finally {
    if (prev === undefined) delete process.env.AUTH_DEV_BYPASS;
    else process.env.AUTH_DEV_BYPASS = prev;
  }
});

test('GET /v1/kubernetes/clusters authenticates with a real bearer token', async () => {
  const prev = process.env.AUTH_DEV_BYPASS;
  process.env.AUTH_DEV_BYPASS = 'false';
  try {
    const server = await buildServer();
    const token = signAccessToken(
      { sub: 'user-1', role: 'platform_admin', tenantId: 'tenant-1' },
      tokenOpts,
    );
    const res = await server.inject({
      method: 'GET',
      url: '/v1/kubernetes/clusters',
      headers: { authorization: `Bearer ${token}` },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(Array.isArray(body.items)).toBe(true);
    await server.close();
  } finally {
    if (prev === undefined) delete process.env.AUTH_DEV_BYPASS;
    else process.env.AUTH_DEV_BYPASS = prev;
  }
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
