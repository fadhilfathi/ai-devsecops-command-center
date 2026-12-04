/**
 * User repository — in-memory default, Postgres when `DATABASE_URL` is set.
 *
 * No credential store exists yet: `POST /v1/auth/dev-login` is a
 * password-less email lookup, so `User` carries no password field and neither
 * implementation hashes or stores one. Both seed the same platform-admin row
 * (the migration seeds it for Postgres) because that row is the only login
 * path today.
 */
import type { User, UserRole, UUID } from '@aicc/shared';
import type { Queryable } from '@aicc/shared/db';

export interface CreateUserInput {
  email: string;
  displayName: string;
  role: UserRole;
  tenantId: UUID;
  passwordHash?: string;
}

export interface UserCredentialRecord {
  user: User;
  passwordHash: string | null;
}

export interface UserRepository {
  list(tenantId: UUID): Promise<User[]>;
  findById(tenantId: UUID, id: UUID): Promise<User | undefined>;
  findByEmail(tenantId: UUID, email: string): Promise<User | undefined>;
  /** Unscoped lookup used ONLY by unauthenticated dev-login (ADR-0013). */
  findByEmailForLogin(email: string): Promise<User | undefined>;
  /** Unscoped lookup used ONLY by `/v1/auth/login` and admin bootstrap (ADR-0023). */
  findCredentialByEmail(email: string): Promise<UserCredentialRecord | undefined>;
  create(input: CreateUserInput): Promise<User>;
  setActive(tenantId: UUID, id: UUID, active: boolean): Promise<User | undefined>;
  setRole(tenantId: UUID, id: UUID, role: UserRole): Promise<User | undefined>;
  setPasswordHash(tenantId: UUID, id: UUID, passwordHash: string): Promise<boolean>;
}

function newId(): UUID {
  return (
    globalThis.crypto?.randomUUID?.() ??
    'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
      const r = (Math.random() * 16) | 0;
      return (c === 'x' ? r : (r & 0x3) | 0x8).toString(16);
    })
  );
}

export function buildUserRepository(): UserRepository {
  const now = () => new Date().toISOString();
  const users = new Map<UUID, User>();
  // Stored separately so public `User` objects never carry `passwordHash`.
  const passwordHashes = new Map<UUID, string>();

  // Seed a platform admin for local development.
  const seedId = '00000000-0000-4000-8000-000000000001';
  users.set(seedId, {
    id: seedId,
    tenantId: '00000000-0000-4000-8000-000000000000',
    email: 'admin@aicc.local',
    displayName: 'Platform Admin',
    role: 'platform_admin',
    active: true,
    createdAt: now(),
    updatedAt: now(),
  });

  return {
    async list(tenantId) {
      return Array.from(users.values()).filter((u) => u.tenantId === tenantId);
    },
    async findById(tenantId, id) {
      const u = users.get(id);
      return u && u.tenantId === tenantId ? u : undefined;
    },
    async findByEmail(tenantId, email) {
      for (const u of users.values()) {
        if (u.tenantId === tenantId && u.email === email) return u;
      }
      return undefined;
    },
    async findByEmailForLogin(email) {
      for (const u of users.values()) if (u.email === email) return u;
      return undefined;
    },
    async findCredentialByEmail(email) {
      for (const u of users.values()) {
        if (u.email === email) {
          return { user: u, passwordHash: passwordHashes.get(u.id) ?? null };
        }
      }
      return undefined;
    },
    async create(input) {
      const id = newId();
      const ts = now();
      const { passwordHash, ...userFields } = input;
      const user: User = { id, ...userFields, active: true, createdAt: ts, updatedAt: ts };
      users.set(id, user);
      if (passwordHash !== undefined) passwordHashes.set(id, passwordHash);
      return user;
    },
    async setActive(tenantId, id, active) {
      const u = users.get(id);
      if (!u || u.tenantId !== tenantId) return undefined;
      const updated: User = { ...u, active, updatedAt: now() };
      users.set(id, updated);
      return updated;
    },
    async setRole(tenantId, id, role) {
      const u = users.get(id);
      if (!u || u.tenantId !== tenantId) return undefined;
      const updated: User = { ...u, role, updatedAt: now() };
      users.set(id, updated);
      return updated;
    },
    async setPasswordHash(tenantId, id, passwordHash) {
      const u = users.get(id);
      if (!u || u.tenantId !== tenantId) return false;
      passwordHashes.set(id, passwordHash);
      users.set(id, { ...u, updatedAt: now() });
      return true;
    },
  };
}

interface UserRow {
  id: UUID;
  tenant_id: UUID;
  email: string;
  display_name: string;
  role: UserRole;
  active: boolean;
  password_hash: string | null;
  created_at: string;
  updated_at: string;
}

function rowToUser(row: UserRow): User {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    email: row.email,
    displayName: row.display_name,
    role: row.role,
    active: row.active,
    createdAt: new Date(row.created_at).toISOString(),
    updatedAt: new Date(row.updated_at).toISOString(),
  };
}

export function buildPgUserRepository(db: Queryable): UserRepository {
  return {
    async list(tenantId) {
      const { rows } = await db.query<UserRow>(
        'SELECT * FROM users WHERE tenant_id = $1 ORDER BY created_at ASC',
        [tenantId],
      );
      return rows.map(rowToUser);
    },
    async findById(tenantId, id) {
      const { rows } = await db.query<UserRow>(
        'SELECT * FROM users WHERE id = $1 AND tenant_id = $2',
        [id, tenantId],
      );
      return rows[0] ? rowToUser(rows[0]) : undefined;
    },
    async findByEmail(tenantId, email) {
      const { rows } = await db.query<UserRow>(
        'SELECT * FROM users WHERE tenant_id = $1 AND email = $2',
        [tenantId, email],
      );
      return rows[0] ? rowToUser(rows[0]) : undefined;
    },
    async findByEmailForLogin(email) {
      const { rows } = await db.query<UserRow>('SELECT * FROM users WHERE email = $1', [email]);
      return rows[0] ? rowToUser(rows[0]) : undefined;
    },
    async findCredentialByEmail(email) {
      const { rows } = await db.query<UserRow>('SELECT * FROM users WHERE email = $1', [email]);
      const row = rows[0];
      return row ? { user: rowToUser(row), passwordHash: row.password_hash } : undefined;
    },
    async create(input) {
      const { rows } = await db.query<UserRow>(
        `INSERT INTO users (id, tenant_id, email, display_name, role, active, password_hash)
         VALUES ($1, $2, $3, $4, $5, true, $6)
         RETURNING *`,
        [
          newId(),
          input.tenantId,
          input.email,
          input.displayName,
          input.role,
          input.passwordHash ?? null,
        ],
      );
      return rowToUser(rows[0]!);
    },
    async setActive(tenantId, id, active) {
      const { rows } = await db.query<UserRow>(
        'UPDATE users SET active = $3, updated_at = now() WHERE id = $1 AND tenant_id = $2 RETURNING *',
        [id, tenantId, active],
      );
      return rows[0] ? rowToUser(rows[0]) : undefined;
    },
    async setRole(tenantId, id, role) {
      const { rows } = await db.query<UserRow>(
        'UPDATE users SET role = $3, updated_at = now() WHERE id = $1 AND tenant_id = $2 RETURNING *',
        [id, tenantId, role],
      );
      return rows[0] ? rowToUser(rows[0]) : undefined;
    },
    async setPasswordHash(tenantId, id, passwordHash) {
      const { rows } = await db.query<{ id: UUID }>(
        'UPDATE users SET password_hash = $3, updated_at = now() WHERE id = $1 AND tenant_id = $2 RETURNING id',
        [id, tenantId, passwordHash],
      );
      return rows.length > 0;
    },
  };
}
