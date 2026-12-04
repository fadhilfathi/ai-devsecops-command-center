import { describe, expect, it } from 'vitest';
import { PGlite } from '@electric-sql/pglite';
import { loadServiceConfig } from '@aicc/shared';
import { signAccessToken } from '@aicc/shared/auth';
import { migrate, type Queryable } from '@aicc/shared/db';
import {
  buildPgUserRepository,
  buildUserRepository,
  type UserRepository,
} from './user.repository.js';
import { MIGRATIONS } from '../db/migrations.js';
import { buildServer } from '../index.js';

const SEED_TENANT = '00000000-0000-4000-8000-000000000000';
const SEED_ADMIN_ID = '00000000-0000-4000-8000-000000000001';
const TENANT_A = '11111111-1111-1111-1111-111111111111';
const TENANT_B = '22222222-2222-2222-2222-222222222222';

async function newPglite(): Promise<Queryable> {
  const db = new PGlite() as unknown as Queryable;
  await migrate(db, MIGRATIONS);
  return db;
}

async function pgRepo(): Promise<UserRepository> {
  return buildPgUserRepository(await newPglite());
}

describe.each([
  ['in-memory', async () => buildUserRepository()],
  ['postgres (pglite)', pgRepo],
] as const)('%s user repository', (_label, build) => {
  it('seeds the platform admin that dev-login looks up by email', async () => {
    const repo = await build();
    const seeded = await repo.findByEmailForLogin('admin@aicc.local');
    expect(seeded).toMatchObject({
      id: SEED_ADMIN_ID,
      tenantId: SEED_TENANT,
      displayName: 'Platform Admin',
      role: 'platform_admin',
      active: true,
    });
    expect(seeded?.createdAt).toBeTruthy();
    expect(seeded?.updatedAt).toBeTruthy();
  });

  it('finds the seeded user by id and email within its tenant', async () => {
    const repo = await build();
    const byEmail = await repo.findByEmail(SEED_TENANT, 'admin@aicc.local');
    const byId = await repo.findById(SEED_TENANT, SEED_ADMIN_ID);
    expect(byId?.email).toBe(byEmail?.email);
  });

  it('returns undefined for an unknown email', async () => {
    const repo = await build();
    expect(await repo.findByEmail(SEED_TENANT, 'nobody@aicc.local')).toBeUndefined();
    expect(await repo.findByEmailForLogin('nobody@aicc.local')).toBeUndefined();
  });

  it('creates an active user and finds it within its tenant', async () => {
    const repo = await build();
    const created = await repo.create({
      email: 'dana@aicc.local',
      displayName: 'Dana Analyst',
      role: 'security_analyst',
      tenantId: TENANT_A,
    });
    expect(created).toMatchObject({
      email: 'dana@aicc.local',
      displayName: 'Dana Analyst',
      role: 'security_analyst',
      tenantId: TENANT_A,
      active: true,
    });
    expect(created.id).toMatch(/^[0-9a-f-]{36}$/);
    expect((await repo.findByEmail(TENANT_A, 'dana@aicc.local'))?.id).toBe(created.id);
    expect((await repo.findById(TENANT_A, created.id))?.displayName).toBe('Dana Analyst');
  });

  it('scopes list to the requested tenant', async () => {
    const repo = await build();
    await repo.create({
      email: 'erin@aicc.local',
      displayName: 'Erin',
      role: 'viewer',
      tenantId: TENANT_A,
    });
    await repo.create({
      email: 'frank@aicc.local',
      displayName: 'Frank',
      role: 'developer',
      tenantId: TENANT_B,
    });

    const listA = (await repo.list(TENANT_A)).map((u) => u.email);
    expect(listA).toEqual(['erin@aicc.local']);

    const listB = (await repo.list(TENANT_B)).map((u) => u.email);
    expect(listB).toEqual(['frank@aicc.local']);

    const listSeed = (await repo.list(SEED_TENANT)).map((u) => u.email);
    expect(listSeed).toEqual(['admin@aicc.local']);
  });

  it('isolates findById and findByEmail across tenants', async () => {
    const repo = await build();
    const userA = await repo.create({
      email: 'alice@aicc.local',
      displayName: 'Alice',
      role: 'security_analyst',
      tenantId: TENANT_A,
    });

    expect(await repo.findById(TENANT_B, userA.id)).toBeUndefined();
    expect(await repo.findByEmail(TENANT_B, userA.email)).toBeUndefined();
    expect(await repo.findById(TENANT_A, SEED_ADMIN_ID)).toBeUndefined();
    expect(await repo.findByEmail(TENANT_A, 'admin@aicc.local')).toBeUndefined();
    // Unscoped login lookup still resolves across tenants.
    expect((await repo.findByEmailForLogin(userA.email))?.id).toBe(userA.id);
  });

  it('deactivates and reactivates a user within its tenant only', async () => {
    const repo = await build();
    const target = await repo.create({
      email: 'bob@aicc.local',
      displayName: 'Bob',
      role: 'developer',
      tenantId: TENANT_A,
    });

    // Cross-tenant setActive must return undefined and not mutate state.
    expect(await repo.setActive(TENANT_B, target.id, false)).toBeUndefined();
    expect((await repo.findById(TENANT_A, target.id))?.active).toBe(true);

    const deactivated = await repo.setActive(TENANT_A, target.id, false);
    expect(deactivated?.active).toBe(false);
    expect((await repo.findById(TENANT_A, target.id))?.active).toBe(false);

    const reactivated = await repo.setActive(TENANT_A, target.id, true);
    expect(reactivated?.active).toBe(true);
    expect((await repo.findByEmail(TENANT_A, 'bob@aicc.local'))?.active).toBe(true);
  });

  it('setActive on an unknown id returns undefined', async () => {
    const repo = await build();
    expect(
      await repo.setActive(TENANT_A, '99999999-9999-4999-8999-999999999999', false),
    ).toBeUndefined();
  });

  it('changes a role within its tenant only', async () => {
    const repo = await build();
    const target = await repo.create({
      email: 'rita@aicc.local',
      displayName: 'Rita',
      role: 'viewer',
      tenantId: TENANT_A,
    });

    // Cross-tenant setRole must return undefined and not mutate state.
    expect(await repo.setRole(TENANT_B, target.id, 'platform_admin')).toBeUndefined();
    expect((await repo.findById(TENANT_A, target.id))?.role).toBe('viewer');
    expect(
      await repo.setRole(TENANT_A, '99999999-9999-4999-8999-999999999999', 'developer'),
    ).toBeUndefined();

    const updated = await repo.setRole(TENANT_A, target.id, 'security_engineer');
    expect(updated?.role).toBe('security_engineer');
    expect((await repo.findById(TENANT_A, target.id))?.role).toBe('security_engineer');
  });

  it('stores and updates password hashes without exposing them on User objects', async () => {
    const repo = await build();
    const created = await repo.create({
      email: 'cred@aicc.local',
      displayName: 'Cred User',
      role: 'security_analyst',
      tenantId: TENANT_A,
      passwordHash: 'scrypt$16384$8$1$aa$bb',
    });

    expect((created as unknown as Record<string, unknown>).passwordHash).toBeUndefined();
    expect((created as unknown as Record<string, unknown>).password_hash).toBeUndefined();

    const cred = await repo.findCredentialByEmail('cred@aicc.local');
    expect(cred?.user.id).toBe(created.id);
    expect(cred?.passwordHash).toBe('scrypt$16384$8$1$aa$bb');

    // Cross-tenant setPasswordHash must fail and leave the hash unchanged.
    expect(await repo.setPasswordHash(TENANT_B, created.id, 'scrypt$16384$8$1$cc$dd')).toBe(false);
    expect((await repo.findCredentialByEmail('cred@aicc.local'))?.passwordHash).toBe(
      'scrypt$16384$8$1$aa$bb',
    );

    // Same-tenant setPasswordHash updates the stored hash.
    expect(await repo.setPasswordHash(TENANT_A, created.id, 'scrypt$16384$8$1$cc$dd')).toBe(true);
    expect((await repo.findCredentialByEmail('cred@aicc.local'))?.passwordHash).toBe(
      'scrypt$16384$8$1$cc$dd',
    );
  });
});

describe('postgres schema constraints', () => {
  it('rejects a duplicate email at the database level', async () => {
    const repo = buildPgUserRepository(await newPglite());
    await repo.create({
      email: 'dup@aicc.local',
      displayName: 'First',
      role: 'developer',
      tenantId: TENANT_A,
    });
    await expect(
      repo.create({
        email: 'dup@aicc.local',
        displayName: 'Second',
        role: 'developer',
        tenantId: TENANT_A,
      }),
    ).rejects.toThrow();
  });
});

describe('postgres dev-login against a fresh database', () => {
  it('issues a token for the seeded platform admin', async () => {
    const db = await newPglite();
    const server = await buildServer({ users: buildPgUserRepository(db) });
    const res = await server.inject({
      method: 'POST',
      url: '/v1/auth/dev-login',
      payload: { email: 'admin@aicc.local' },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toMatchObject({
      user: { id: SEED_ADMIN_ID, role: 'platform_admin' },
      accessToken: expect.any(String),
      refreshToken: expect.any(String),
    });
    await server.close();
  });

  it('404s an unknown email rather than issuing a token', async () => {
    const db = await newPglite();
    const server = await buildServer({ users: buildPgUserRepository(db) });
    const res = await server.inject({
      method: 'POST',
      url: '/v1/auth/dev-login',
      payload: { email: 'nobody@aicc.local' },
    });
    expect(res.statusCode).toBe(404);
    await server.close();
  });
});

describe('auth route tenant isolation', () => {
  const authCfg = loadServiceConfig('auth-service', '0.1.0').auth;

  function tokenFor(sub: string, tenantId: string, email: string, role = 'security_analyst') {
    return signAccessToken(
      { sub, tenantId, email, role },
      { secret: authCfg.secret, issuer: authCfg.issuer, audience: authCfg.audience },
    );
  }

  it('enforces tenant boundaries across /me, /users, and /users/:id/role', async () => {
    const repo = buildPgUserRepository(await newPglite());
    const userA = await repo.create({
      email: 'alice@tenant-a.local',
      displayName: 'Alice A',
      role: 'security_analyst',
      tenantId: TENANT_A,
    });
    const userB = await repo.create({
      email: 'bob@tenant-b.local',
      displayName: 'Bob B',
      role: 'developer',
      tenantId: TENANT_B,
    });

    const server = await buildServer({ users: repo });
    const jwtA = tokenFor(userA.id, TENANT_A, userA.email);
    const adminA = tokenFor(userA.id, TENANT_A, userA.email, 'platform_admin');
    const adminB = tokenFor(userB.id, TENANT_B, userB.email, 'platform_admin');
    const forgedForeignMe = tokenFor(userA.id, TENANT_B, userA.email);

    // GET /v1/auth/me — own tenant 200, foreign tenant 404
    const meOwn = await server.inject({
      method: 'GET',
      url: '/v1/auth/me',
      headers: { authorization: `Bearer ${jwtA}` },
    });
    expect(meOwn.statusCode).toBe(200);
    expect(meOwn.json().user.id).toBe(userA.id);

    const meForeign = await server.inject({
      method: 'GET',
      url: '/v1/auth/me',
      headers: { authorization: `Bearer ${forgedForeignMe}` },
    });
    expect(meForeign.statusCode).toBe(404);

    // GET /v1/users — returns only caller's tenant
    const listA = await server.inject({
      method: 'GET',
      url: '/v1/users',
      headers: { authorization: `Bearer ${jwtA}` },
    });
    expect(listA.statusCode).toBe(200);
    expect(listA.json().items.map((u: { email: string }) => u.email)).toEqual([
      'alice@tenant-a.local',
    ]);

    // POST /v1/users — strips body tenantId and binds JWT tenantId
    const createdRes = await server.inject({
      method: 'POST',
      url: '/v1/users',
      headers: { authorization: `Bearer ${adminA}` },
      payload: {
        email: 'carol@tenant-a.local',
        displayName: 'Carol A',
        role: 'viewer',
        tenantId: TENANT_B,
      },
    });
    expect(createdRes.statusCode).toBe(201);
    expect(createdRes.json().user.tenantId).toBe(TENANT_A);

    // PATCH /v1/users/:id/role — 404 cross-tenant, 200 own tenant
    const patchForeign = await server.inject({
      method: 'PATCH',
      url: `/v1/users/${userA.id}/role`,
      headers: { authorization: `Bearer ${adminB}` },
      payload: { role: 'platform_admin' },
    });
    expect(patchForeign.statusCode).toBe(404);

    const patchOwn = await server.inject({
      method: 'PATCH',
      url: `/v1/users/${userA.id}/role`,
      headers: { authorization: `Bearer ${adminA}` },
      payload: { role: 'developer' },
    });
    expect(patchOwn.statusCode).toBe(200);
    expect(patchOwn.json().user.role).toBe('developer');

    // POST /v1/auth/dev-login — unscoped lookup resolves user's tenant
    const loginRes = await server.inject({
      method: 'POST',
      url: '/v1/auth/dev-login',
      payload: { email: 'bob@tenant-b.local' },
    });
    expect(loginRes.statusCode).toBe(200);
    expect(loginRes.json().user.tenantId).toBe(TENANT_B);

    await server.close();
  });
});
