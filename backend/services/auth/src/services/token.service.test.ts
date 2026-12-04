import { afterEach, describe, expect, it, vi } from 'vitest';
import { buildTokenService, type AccessTokenPayload } from './token.service.js';

const deps = {
  secret: 'token-service-test-secret-value',
  issuer: 'aicc',
  audience: 'aicc-api',
  accessTtl: '15m',
  refreshTtl: '1h',
};

const alice: AccessTokenPayload = {
  sub: '11111111-1111-4111-8111-111111111111',
  role: 'viewer',
  tenantId: '00000000-0000-4000-8000-000000000000',
};
const bob: AccessTokenPayload = { ...alice, sub: '22222222-2222-4222-8222-222222222222' };

function jtiOf(refreshToken: string): string {
  const body = refreshToken.split('.')[1]!;
  return (JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as { jti: string }).jti;
}

describe('token service', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('revokeAllForUser invalidates every refresh token of that user only', async () => {
    const tokens = buildTokenService(deps);
    const a1 = await tokens.issue(alice);
    const a2 = await tokens.issue(alice);
    const b1 = await tokens.issue(bob);

    tokens.revokeAllForUser(alice.sub);

    expect(await tokens.rotateRefresh(a1.refreshToken)).toBeUndefined();
    expect(await tokens.rotateRefresh(a2.refreshToken)).toBeUndefined();
    expect(await tokens.rotateRefresh(b1.refreshToken)).toBeDefined();
  });

  it('sweeps expired refresh entries on issue and rejects expired tokens', async () => {
    vi.useFakeTimers();
    const tokens = buildTokenService({ ...deps, refreshTtl: '1s' });
    const expired = await tokens.issue(alice);

    vi.advanceTimersByTime(5_000);
    const del = vi.spyOn(Map.prototype, 'delete');
    await tokens.issue(bob);

    expect(del).toHaveBeenCalledWith(jtiOf(expired.refreshToken));
    expect(await tokens.rotateRefresh(expired.refreshToken)).toBeUndefined();
  });
});
