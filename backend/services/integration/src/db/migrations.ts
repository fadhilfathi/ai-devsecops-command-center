/**
 * Postgres schema migrations for integration-service (S12).
 *
 * Kept as a TS module (not `.sql` files on disk) so the migration source
 * ships with the compiled `dist/` output with no extra copy step — see
 * `@aicc/shared/db`'s `migrate()`.
 */
import type { Logger } from '@aicc/shared';
import type { Keyring } from '@aicc/shared/crypto';
import type { Migration, Queryable } from '@aicc/shared/db';
import { encryptIntegrationConfig } from '../repositories/integration.repository.js';

export const MIGRATIONS: Migration[] = [
  {
    name: '001_integrations_syncs',
    sql: `
      CREATE TABLE integrations (
        id uuid PRIMARY KEY,
        tenant_id uuid NOT NULL,
        provider text NOT NULL,
        name text NOT NULL,
        config jsonb NOT NULL DEFAULT '{}'::jsonb,
        enabled boolean NOT NULL DEFAULT true,
        last_sync_at timestamptz,
        created_at timestamptz NOT NULL DEFAULT now(),
        updated_at timestamptz NOT NULL DEFAULT now()
      );
      CREATE INDEX integrations_tenant_id_idx ON integrations (tenant_id);

      CREATE TABLE syncs (
        id uuid PRIMARY KEY,
        tenant_id uuid NOT NULL,
        integration_id uuid NOT NULL,
        kind text NOT NULL,
        status text NOT NULL,
        started_at timestamptz NOT NULL DEFAULT now(),
        finished_at timestamptz,
        error text,
        metadata jsonb NOT NULL DEFAULT '{}'::jsonb
      );
      CREATE INDEX syncs_tenant_id_idx ON syncs (tenant_id);
      CREATE INDEX syncs_integration_id_idx ON syncs (integration_id);
      CREATE INDEX syncs_tenant_status_idx ON syncs (tenant_id, status);
    `,
  },
];

interface IntegrationConfigRow {
  id: string;
  config: Record<string, unknown> | string;
}

/**
 * One-shot, idempotent encryption of any legacy `integrations` rows still
 * holding plaintext `config.token` / `config.pat` values. Safe to call on
 * every boot: already-encrypted `v1.*` envelopes are skipped without
 * double-encryption.
 */
export async function migrateIntegrationCredentials(
  db: Queryable,
  keyring: Keyring,
  logger: Logger,
): Promise<void> {
  const { rows } = await db.query<IntegrationConfigRow>(
    `SELECT id, config FROM integrations
     WHERE config->>'token' IS NOT NULL OR config->>'pat' IS NOT NULL`,
  );
  let migrated = 0;
  for (const row of rows) {
    const rawConfig: Record<string, unknown> =
      typeof row.config === 'string' ? JSON.parse(row.config) : row.config;
    const { config, changed } = encryptIntegrationConfig(rawConfig, keyring);
    if (!changed) continue;
    await db.query(`UPDATE integrations SET config = $2::jsonb, updated_at = now() WHERE id = $1`, [
      row.id,
      JSON.stringify(config),
    ]);
    migrated++;
  }
  if (migrated > 0) {
    logger.info({ migrated }, 'integration-service: re-encrypted integration credentials at rest');
  }
}
