/**
 * Auth routes — login, refresh, logout, current-user, user CRUD.
 *
 * Sprint 1 uses email + password-less dev login (POST /dev-login).
 * Real credential-based auth, MFA, and SSO are added in Sprint 2.
 */
import type { FastifyInstance, FastifyPluginAsync, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';
import {
  AppError,
  EventTypes,
  ForbiddenError,
  NotFoundError,
  UnauthorizedError,
  type EventBus,
  type Logger,
  type User,
  type UserRole,
} from '@aicc/shared';
import type { UserRepository } from '../services/user.repository.js';
import type { TokenService } from '../services/token.service.js';
import {
  getDummyPasswordHash,
  hashPassword,
  MAX_PASSWORD_LENGTH,
  MIN_PASSWORD_LENGTH,
  verifyPassword,
} from '../services/password.service.js';

interface Deps {
  logger: Logger;
  users: UserRepository;
  tokens: TokenService;
  bus: EventBus;
  /** Node environment; dev-login is never registered when this is 'production'. */
  environment: string;
}

const LoginSchema = z.object({
  email: z.string().email(),
});

const PasswordSchema = z.string().min(MIN_PASSWORD_LENGTH).max(MAX_PASSWORD_LENGTH);

const CredentialLoginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1).max(MAX_PASSWORD_LENGTH),
});

const ChangePasswordSchema = z.object({
  currentPassword: z.string().min(1).max(MAX_PASSWORD_LENGTH).optional(),
  newPassword: PasswordSchema,
});

const CreateUserSchema = z.object({
  email: z.string().email(),
  displayName: z.string().min(1).max(120),
  role: z.enum([
    'platform_admin',
    'security_engineer',
    'security_analyst',
    'compliance_officer',
    'developer',
    'viewer',
  ]),
  password: PasswordSchema.optional(),
});

function requireTenant(tenantId: string | undefined, reply: FastifyReply): string | undefined {
  if (!tenantId) {
    reply.code(400).send({ error: 'BadRequest', message: 'Missing tenant context' });
    return undefined;
  }
  return tenantId;
}

// Role comes only from the verified access token (buildAuthHook), never from the body or headers.
function requireAdmin(req: FastifyRequest): void {
  if (req.userRole !== 'platform_admin') {
    throw new ForbiddenError("Requires role 'platform_admin'");
  }
}

export const buildAuthRoutes: FastifyPluginAsync<Deps> = async (server: FastifyInstance, opts) => {
  const { logger, users, tokens, bus, environment } = opts;

  // POST /v1/auth/login — credential login, always registered including production.
  server.post(
    '/v1/auth/login',
    { config: { rateLimit: { max: 10, timeWindow: '1 minute' } } },
    async (req, reply) => {
      const body = CredentialLoginSchema.parse(req.body);
      const cred = await users.findCredentialByEmail(body.email);
      const valid = await verifyPassword(
        body.password,
        cred?.passwordHash ?? (await getDummyPasswordHash()),
      );
      if (!cred || !cred.passwordHash || !valid || !cred.user.active) {
        throw new UnauthorizedError('Invalid credentials');
      }

      const pair = await tokens.issue({
        sub: cred.user.id,
        email: cred.user.email,
        role: cred.user.role,
        tenantId: cred.user.tenantId,
      });

      await bus.publish({
        type: EventTypes.AUTH_USER_LOGGED_IN,
        version: 1,
        source: 'auth-service',
        tenantId: cred.user.tenantId,
        severity: 'info',
        data: { userId: cred.user.id, email: cred.user.email, method: 'password' },
      });

      reply.code(200).send({ user: cred.user, ...pair });
    },
  );

  // POST /v1/auth/dev-login  — password-less dev login. Never registered in production;
  // the only login path (sprint 1). Never registered in production; the
  // token's tenant always comes from the seeded user record, never the
  // client.
  if (environment === 'production') {
    logger.warn('dev-login route disabled: NODE_ENV=production');
  } else {
    logger.warn('dev-login route enabled: password-less login, do not enable in production');
    server.post(
      '/v1/auth/dev-login',
      // Credential-stuffing/brute-force surface — much tighter than the
      // service-wide default (see @aicc/shared registerSecurityPlugins).
      { config: { rateLimit: { max: 10, timeWindow: '1 minute' } } },
      async (req, reply) => {
        const body = LoginSchema.parse(req.body);
        const user = await users.findByEmailForLogin(body.email);
        if (!user) throw new NotFoundError('User', body.email);
        if (!user.active) throw new ForbiddenError('User is inactive');

        const pair = await tokens.issue({
          sub: user.id,
          email: user.email,
          role: user.role,
          tenantId: user.tenantId,
        });

        await bus.publish({
          type: EventTypes.AUTH_USER_LOGGED_IN,
          version: 1,
          source: 'auth-service',
          tenantId: user.tenantId,
          severity: 'info',
          data: { userId: user.id, email: user.email },
        });

        reply.code(200).send({ user, ...pair });
      },
    );
  }

  // POST /v1/auth/refresh
  server.post(
    '/v1/auth/refresh',
    { config: { rateLimit: { max: 10, timeWindow: '1 minute' } } },
    async (req, reply) => {
      const body = z.object({ refreshToken: z.string() }).parse(req.body);
      const pair = await tokens.rotateRefresh(body.refreshToken);
      if (!pair) throw new UnauthorizedError('Invalid refresh token');
      reply.code(200).send(pair);
    },
  );

  // POST /v1/auth/logout
  server.post('/v1/auth/logout', async (req) => {
    await bus.publish({
      type: EventTypes.AUTH_USER_LOGGED_OUT,
      version: 1,
      source: 'auth-service',
      tenantId: req.tenantId || '',
      severity: 'info',
      data: { userId: req.userId || 'unknown' },
    });
    return { ok: true };
  });

  // POST /v1/auth/password
  server.post(
    '/v1/auth/password',
    { config: { rateLimit: { max: 10, timeWindow: '1 minute' } } },
    async (req, reply) => {
      if (!req.userId) throw new UnauthorizedError();
      const tenantId = requireTenant(req.tenantId, reply);
      if (!tenantId) return;

      const body = ChangePasswordSchema.parse(req.body);
      const user = await users.findById(tenantId, req.userId);
      if (!user) throw new NotFoundError('User', req.userId);

      const cred = await users.findCredentialByEmail(user.email);
      if (cred?.passwordHash) {
        if (
          !body.currentPassword ||
          !(await verifyPassword(body.currentPassword, cred.passwordHash))
        ) {
          throw new UnauthorizedError('Invalid current password');
        }
      }

      const newHash = await hashPassword(body.newPassword);
      await users.setPasswordHash(tenantId, user.id, newHash);
      tokens.revokeAllForUser(user.id);
      return { ok: true };
    },
  );

  // GET /v1/auth/me
  server.get('/v1/auth/me', async (req, reply) => {
    if (!req.userId) throw new UnauthorizedError();
    const tenantId = requireTenant(req.tenantId, reply);
    if (!tenantId) return;
    const user = await users.findById(tenantId, req.userId);
    if (!user) throw new NotFoundError('User', req.userId);
    return { user };
  });

  // GET /v1/users
  server.get('/v1/users', async (req, reply) => {
    const tenantId = requireTenant(req.tenantId, reply);
    if (!tenantId) return;
    const list = await users.list(tenantId);
    return { items: list, total: list.length, page: 1, pageSize: list.length };
  });

  // POST /v1/users
  server.post('/v1/users', async (req, reply) => {
    requireAdmin(req);
    const tenantId = requireTenant(req.tenantId, reply);
    if (!tenantId) return;
    const { password, ...userFields } = CreateUserSchema.parse(req.body);
    const passwordHash = password ? await hashPassword(password) : undefined;
    const user = await users.create({ ...userFields, tenantId, passwordHash });
    reply.code(201).send({ user });
  });

  // PATCH /v1/users/:id/role
  server.patch<{ Params: { id: string }; Body: { role: UserRole } }>(
    '/v1/users/:id/role',
    async (req, reply) => {
      requireAdmin(req);
      const tenantId = requireTenant(req.tenantId, reply);
      if (!tenantId) return;
      const body = z.object({ role: CreateUserSchema.shape.role }).parse(req.body);
      const updated = await users.setRole(tenantId, req.params.id, body.role);
      if (!updated) throw new NotFoundError('User', req.params.id);
      // Refresh reissues the stored claims, so old refresh tokens would keep the old role.
      tokens.revokeAllForUser(updated.id);
      logger.info({ userId: updated.id, role: body.role }, 'role changed');
      return { user: updated };
    },
  );

  logger.debug('auth routes registered');
};

// Re-export for type-safe use in tests
export type { AppError, User };
