import { describe, expect, it, vi } from 'vitest';
import { PGlite } from '@electric-sql/pglite';
import type { Logger } from '@aicc/shared';
import {
  decryptSecret,
  encryptSecret,
  generateKey,
  isEncryptedSecret,
  parseKeyring,
} from '@aicc/shared/crypto';
import { migrate, type Queryable } from '@aicc/shared/db';
import {
  buildIntegrationRepository,
  buildPgIntegrationRepository,
  type IntegrationRepository,
} from './integration.repository.js';
import { MIGRATIONS, migrateIntegrationCredentials } from '../db/migrations.js';

async function newPglite(): Promise<Queryable> {
  const db = new PGlite() as unknown as Queryable;
  await migrate(db, MIGRATIONS);
  return db;
}

async function pgRepo(): Promise<IntegrationRepository> {
  return buildPgIntegrationRepository(await newPglite());
}

describe.each([
  ['in-memory', async () => buildIntegrationRepository()],
  ['postgres (pglite)', pgRepo],
] as const)('%s integration repository', (_label, build) => {
  const tenantA = '11111111-1111-1111-1111-111111111111';
  const tenantB = '22222222-2222-2222-2222-222222222222';

  it('creates and lists integrations scoped by tenant', async () => {
    const repo = await build();
    await repo.create({ tenantId: tenantA, provider: 'github', name: 'a1' });
    await repo.create({ tenantId: tenantB, provider: 'gitlab', name: 'b1' });

    const listA = await repo.list(tenantA);
    expect(listA).toHaveLength(1);
    expect(listA[0]).toMatchObject({ name: 'a1', tenantId: tenantA, provider: 'github' });

    const listB = await repo.list(tenantB);
    expect(listB).toHaveLength(1);
    expect(listB[0]?.name).toBe('b1');
  });

  it('defaults config to {} and enabled to true', async () => {
    const repo = await build();
    const created = await repo.create({ tenantId: tenantA, provider: 'slack', name: 'defaults' });
    expect(created.config).toEqual({});
    expect(created.enabled).toBe(true);
    expect(created.lastSyncAt).toBeUndefined();
  });

  it('honours an explicit enabled: false at create time', async () => {
    const repo = await build();
    const created = await repo.create({
      tenantId: tenantA,
      provider: 'jira',
      name: 'disabled',
      enabled: false,
    });
    expect(created.enabled).toBe(false);
    const found = await repo.findById(created.id, tenantA);
    expect(found?.enabled).toBe(false);
  });

  it('round-trips nested config through storage', async () => {
    const repo = await build();
    const config = {
      token: 'ghp_secret',
      org: 'aicc',
      nested: { deep: { value: 42 }, list: [1, 'two', { three: true }] },
      empty: [],
    };
    const created = await repo.create({
      tenantId: tenantA,
      provider: 'github',
      name: 'with-config',
      config,
    });
    expect(created.config).toEqual(config);
    const found = await repo.findById(created.id, tenantA);
    expect(found?.config).toEqual(config);
  });

  it('findById respects tenant isolation', async () => {
    const repo = await build();
    const created = await repo.create({ tenantId: tenantA, provider: 'github', name: 'c1' });
    expect(await repo.findById(created.id, tenantA)).toMatchObject({ id: created.id });
    expect(await repo.findById(created.id, tenantB)).toBeUndefined();
  });

  it('setEnabled toggles only for the owning tenant', async () => {
    const repo = await build();
    const created = await repo.create({ tenantId: tenantA, provider: 'github', name: 'c2' });

    expect(await repo.setEnabled(created.id, tenantB, false)).toBeUndefined();
    expect((await repo.findById(created.id, tenantA))?.enabled).toBe(true);

    const updated = await repo.setEnabled(created.id, tenantA, false);
    expect(updated?.enabled).toBe(false);
    expect((await repo.findById(created.id, tenantA))?.enabled).toBe(false);
  });

  it('remove deletes only the tenant-owned integration', async () => {
    const repo = await build();
    const created = await repo.create({ tenantId: tenantA, provider: 'github', name: 'c3' });
    expect(await repo.remove(created.id, tenantB)).toBe(false);
    expect(await repo.remove(created.id, tenantA)).toBe(true);
    expect(await repo.findById(created.id, tenantA)).toBeUndefined();
  });

  it('recordSync stores lastSyncAt and bumps updatedAt', async () => {
    const repo = await build();
    const created = await repo.create({ tenantId: tenantA, provider: 'github', name: 'c4' });
    const at = '2026-01-02T03:04:05.000Z';

    expect(await repo.recordSync(created.id, tenantB, at)).toBeUndefined();

    const synced = await repo.recordSync(created.id, tenantA, at);
    expect(synced?.lastSyncAt).toBe(at);
    expect(synced?.updatedAt).toBe(at);
    expect((await repo.findById(created.id, tenantA))?.lastSyncAt).toBe(at);
  });

  it('list orders by creation order', async () => {
    const repo = await build();
    const first = await repo.create({ tenantId: tenantA, provider: 'github', name: 'first' });
    const second = await repo.create({ tenantId: tenantA, provider: 'github', name: 'second' });
    const list = await repo.list(tenantA);
    expect(list.map((i) => i.id)).toEqual([first.id, second.id]);
  });
});

describe('integration credential encryption at rest', () => {
  const tenantA = '11111111-1111-1111-1111-111111111111';
  const keyring = parseKeyring(`v1:${generateKey()}`);

  it.each([
    ['in-memory', async () => buildIntegrationRepository(keyring)],
    ['postgres (pglite)', async () => buildPgIntegrationRepository(await newPglite(), keyring)],
  ] as const)(
    '%s encrypts config.token and config.pat on write without double-encrypting',
    async (_label, build) => {
      const repo = await build();
      const preEncrypted = encryptSecret(keyring, 'ghp_already_encrypted');
      const created = await repo.create({
        tenantId: tenantA,
        provider: 'github',
        name: 'enc-test',
        config: {
          owner: 'acme',
          repo: 'widgets',
          token: 'ghp_plain_token',
          pat: preEncrypted,
        },
      });

      expect(created.config.owner).toBe('acme');
      expect(created.config.repo).toBe('widgets');
      expect(created.config.token).not.toBe('ghp_plain_token');
      expect(isEncryptedSecret(String(created.config.token))).toBe(true);
      expect(decryptSecret(keyring, String(created.config.token))).toBe('ghp_plain_token');

      // Already-encrypted envelope must not be double-encrypted.
      expect(created.config.pat).toBe(preEncrypted);
      expect(decryptSecret(keyring, String(created.config.pat))).toBe('ghp_already_encrypted');
    },
  );

  it('migrateIntegrationCredentials encrypts legacy plaintext rows idempotently in Postgres', async () => {
    const db = await newPglite();
    const plainRepo = buildPgIntegrationRepository(db);
    const alreadyEncrypted = encryptSecret(keyring, 'ghp_existing_cipher');

    const legacyTokenRow = await plainRepo.create({
      tenantId: tenantA,
      provider: 'github',
      name: 'legacy-token',
      config: { owner: 'acme', repo: 'one', token: 'ghp_legacy_1' },
    });
    const legacyPatRow = await plainRepo.create({
      tenantId: tenantA,
      provider: 'github',
      name: 'legacy-pat',
      config: { owner: 'acme', repo: 'two', pat: 'ghp_legacy_2' },
    });
    const alreadyEncRow = await plainRepo.create({
      tenantId: tenantA,
      provider: 'github',
      name: 'already-enc',
      config: { owner: 'acme', repo: 'three', token: alreadyEncrypted },
    });

    const logger = { info: vi.fn(), warn: vi.fn() } as unknown as Logger;
    await migrateIntegrationCredentials(db, keyring, logger);

    const encRepo = buildPgIntegrationRepository(db, keyring);
    const after1 = await encRepo.findById(legacyTokenRow.id, tenantA);
    const after2 = await encRepo.findById(legacyPatRow.id, tenantA);
    const after3 = await encRepo.findById(alreadyEncRow.id, tenantA);

    expect(isEncryptedSecret(String(after1?.config.token))).toBe(true);
    expect(decryptSecret(keyring, String(after1?.config.token))).toBe('ghp_legacy_1');
    expect(after1?.config.owner).toBe('acme');

    expect(isEncryptedSecret(String(after2?.config.pat))).toBe(true);
    expect(decryptSecret(keyring, String(after2?.config.pat))).toBe('ghp_legacy_2');

    // Already-encrypted row must remain untouched (no double encryption).
    expect(after3?.config.token).toBe(alreadyEncrypted);

    // Re-running migration is a no-op and does not re-encrypt or log again.
    const snapshot1 = after1?.config.token;
    const snapshot2 = after2?.config.pat;
    await migrateIntegrationCredentials(db, keyring, logger);
    expect((await encRepo.findById(legacyTokenRow.id, tenantA))?.config.token).toBe(snapshot1);
    expect((await encRepo.findById(legacyPatRow.id, tenantA))?.config.pat).toBe(snapshot2);
    expect(logger.info).toHaveBeenCalledTimes(1);
  });
});
