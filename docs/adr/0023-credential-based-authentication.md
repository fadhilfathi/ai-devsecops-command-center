# 0023 — Credential-based authentication in `@aicc/auth-service`

Status: accepted
Date: 2026-12-02

## Context

Prior to this change, `@aicc/auth-service` only supported password-less `POST /v1/auth/dev-login` (disabled when `NODE_ENV=production`) and had no password storage or verification path. Additionally, `TokenService.rotateRefresh` relied on an unsafe cast (`stored as typeof stored & { payload?: AccessTokenPayload }`) and omitted explicit `expiresAt` checks against the in-memory refresh store.

## Decision

1. **Stdlib `node:crypto` scrypt password hashing (`password.service.ts`)**:
   - Hash passwords with a 16-byte random salt and `scrypt` (`N=16384`, `r=8`, `p=1`, `KEY_LEN=64`), encoded as `scrypt$N$r$p$saltHex$hashHex`.
   - Enforce password length bounds (`12..128` characters) and strict scrypt parameter bounds (`N` power of 2 in `[1024, 65536]`, `r` in `[1, 16]`, `p` in `[1, 4]`) on verification, comparing digests with `timingSafeEqual`.
   - Use a lazily cached dummy scrypt hash (`getDummyPasswordHash`) during login when a user is missing or has no password set so verification stays constant-time.

2. **Schema & repository separation**:
   - Add migration `002_user_passwords` (`ALTER TABLE users ADD COLUMN IF NOT EXISTS password_hash text;`).
   - Keep `passwordHash` out of public `User` objects (`rowToUser` and a separate `passwordHashes` map in-memory).
   - Expose `findCredentialByEmail` (unscoped, strictly for `/v1/auth/login` and admin bootstrap) and tenant-scoped `setPasswordHash(tenantId, id, passwordHash)`.

3. **Routes & bootstrap**:
   - Always register `POST /v1/auth/login` (including `production`, rate-limited 10/min), returning `401 Invalid credentials` on unknown user, missing hash, bad password, or inactive account.
   - Allow optional `password` on `POST /v1/users` and add authenticated `POST /v1/auth/password` (verifying `currentPassword` when a hash already exists).
   - Support `AUTH_BOOTSTRAP_ADMIN_PASSWORD` (fail-closed if outside `12..128` chars) to set an initial password on `admin@aicc.local` only when no hash exists yet.

4. **Refresh token rotation fix (`token.service.ts`)**:
   - Store `AccessTokenPayload` directly in `refreshStore` and enforce `stored.expiresAt < Date.now()` in `rotateRefresh`.

## Consequences

- `@aicc/auth-service` supports real credential-based authentication in all environments with zero new dependencies.
- `POST /v1/auth/dev-login` remains disabled in `production` (ADR-0013) while `POST /v1/auth/login` provides the production login path.
- Existing password-less users must have a password set via `POST /v1/auth/password` or `AUTH_BOOTSTRAP_ADMIN_PASSWORD` before using `/v1/auth/login`.

## References

- [ADR-0010 — Postgres persistence](./0010-postgres-persistence.md)
- [ADR-0013 — Dev-login and tenant isolation](./0013-dev-login-and-tenant-isolation.md)
- [ADR-0022 — Release-readiness gate and persistence scope](./0022-release-readiness-gate-and-persistence-scope.md)
