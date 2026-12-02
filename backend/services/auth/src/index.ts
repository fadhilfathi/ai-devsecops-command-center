/**
 * Auth Service — entry point.
 */
import { pathToFileURL } from 'node:url';
import Fastify, { type FastifyInstance, type FastifyError } from 'fastify';
import { registerHttpMetrics } from '@aicc/observability';
import {
  createLogger,
  loadServiceConfig,
  registerGracefulShutdown,
  registerSecurityPlugins,
  createEventBus,
  buildAuthHook,
  type EventBus,
} from '@aicc/shared';
import { loadEnv } from './config.js';
import { buildAuthRoutes } from './routes/auth.js';
import { buildHealthRoutes } from './routes/health.js';
import {
  buildPgUserRepository,
  buildUserRepository,
  type UserRepository,
} from './services/user.repository.js';
import { buildTokenService } from './services/token.service.js';
import {
  hashPassword,
  MAX_PASSWORD_LENGTH,
  MIN_PASSWORD_LENGTH,
} from './services/password.service.js';
import { createPool, migrate } from '@aicc/shared/db';
import { MIGRATIONS, SEED_PLATFORM_ADMIN_EMAIL } from './db/migrations.js';

const SERVICE_NAME = 'auth-service';
const SERVICE_VERSION = '0.1.0';

export interface AuthServiceDeps {
  bus: EventBus;
  users: UserRepository;
  tokens: ReturnType<typeof buildTokenService>;
  bootstrapAdminPassword?: string;
}

export async function buildServer(deps?: Partial<AuthServiceDeps>): Promise<FastifyInstance> {
  const env = loadEnv();
  const cfg = loadServiceConfig(SERVICE_NAME, SERVICE_VERSION);
  const logger = createLogger({ service: cfg.name, version: cfg.version, level: cfg.logLevel });

  const bootstrapAdminPassword = deps?.bootstrapAdminPassword ?? env.AUTH_BOOTSTRAP_ADMIN_PASSWORD;
  if (
    bootstrapAdminPassword &&
    (bootstrapAdminPassword.length < MIN_PASSWORD_LENGTH ||
      bootstrapAdminPassword.length > MAX_PASSWORD_LENGTH)
  ) {
    throw new Error(
      `AUTH_BOOTSTRAP_ADMIN_PASSWORD must be between ${MIN_PASSWORD_LENGTH} and ${MAX_PASSWORD_LENGTH} characters`,
    );
  }

  const bus = deps?.bus ?? createEventBus({ ...cfg.eventBus, serviceName: SERVICE_NAME, logger });

  const db = cfg.databaseUrl ? createPool(cfg.databaseUrl) : undefined;
  if (db) {
    await migrate(db, MIGRATIONS);
  }

  const users = deps?.users ?? (db ? buildPgUserRepository(db) : buildUserRepository());
  if (bootstrapAdminPassword) {
    const cred = await users.findCredentialByEmail(SEED_PLATFORM_ADMIN_EMAIL);
    if (cred && !cred.passwordHash) {
      const hash = await hashPassword(bootstrapAdminPassword);
      await users.setPasswordHash(cred.user.tenantId, cred.user.id, hash);
      logger.info('bootstrapped initial password for platform admin');
    }
  }
  const tokens =
    deps?.tokens ??
    buildTokenService({
      secret: cfg.auth.secret,
      issuer: cfg.auth.issuer,
      audience: cfg.auth.audience,
      accessTtl: env.JWT_ACCESS_TTL,
      refreshTtl: env.JWT_REFRESH_TTL,
    });

  const server = Fastify({
    loggerInstance: logger,
    disableRequestLogging: false,
    trustProxy: cfg.security.trustProxy,
    bodyLimit: cfg.security.bodyLimitBytes,
    genReqId: () => globalThis.crypto?.randomUUID?.() ?? Math.random().toString(36).slice(2),
  });

  await registerSecurityPlugins(server, cfg);
  registerHttpMetrics(server);

  // Decorate request context for downstream handlers.
  server.decorateRequest('tenantId', '');
  server.decorateRequest('userId', '');

  // login, dev-login, and refresh are how a client gets a token in the first
  // place, so they can't require one.
  server.addHook(
    'onRequest',
    buildAuthHook({
      ...cfg.auth,
      optionalPaths: ['/v1/auth/login', '/v1/auth/dev-login', '/v1/auth/refresh'],
      logger,
    }),
  );
  server.addHook('onRequest', async (req) => {
    logger.debug({ tenantId: req.tenantId, userId: req.userId, url: req.url }, 'request');
  });

  await server.register(buildHealthRoutes, { logger, cfg, bus });
  await server.register(buildAuthRoutes, {
    logger,
    users,
    tokens,
    bus,
    environment: cfg.environment,
  });

  server.setErrorHandler<FastifyError>((err, _req, reply) => {
    logger.error({ err }, 'unhandled error');
    if (reply.statusCode < 400) reply.code(err.statusCode ?? 500);
    reply.send({
      code: err.code ?? 'INTERNAL_ERROR',
      message: err.message ?? 'Internal Server Error',
    });
  });

  if (db) {
    server.addHook('onClose', async () => {
      await db.end();
    });
  }
  server.addHook('onClose', async () => {
    await bus.close();
  });

  return server;
}

async function main(): Promise<void> {
  const env = loadEnv();
  const cfg = loadServiceConfig(SERVICE_NAME, SERVICE_VERSION);
  const logger = createLogger({ service: cfg.name, version: cfg.version, level: cfg.logLevel });

  const server = await buildServer();
  registerGracefulShutdown(server, logger);

  try {
    await server.listen({ port: cfg.port, host: cfg.host });
    logger.info({ port: cfg.port, host: cfg.host, env: env.NODE_ENV }, `${SERVICE_NAME} listening`);
  } catch (err) {
    logger.error({ err }, 'failed to start');
    process.exit(1);
  }
}

// Run when executed directly (not when imported by tests).
const isMain =
  process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  void main();
}
