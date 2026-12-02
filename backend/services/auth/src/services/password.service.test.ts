import { describe, expect, it } from 'vitest';
import {
  getDummyPasswordHash,
  hashPassword,
  SCRYPT_N,
  SCRYPT_P,
  SCRYPT_R,
  verifyPassword,
} from './password.service.js';

describe('password service', () => {
  it('hashes and verifies a valid password', async () => {
    const hash = await hashPassword('correct-horse-battery-staple');
    expect(hash.startsWith(`scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$`)).toBe(true);
    expect(await verifyPassword('correct-horse-battery-staple', hash)).toBe(true);
    expect(await verifyPassword('wrong-password-value', hash)).toBe(false);
  });

  it('produces unique salts for identical passwords', async () => {
    const a = await hashPassword('same-password-twice');
    const b = await hashPassword('same-password-twice');
    expect(a).not.toBe(b);
  });

  it('rejects malformed hashes and out-of-bounds scrypt parameters', async () => {
    const valid = await hashPassword('another-strong-password');
    const parts = valid.split('$');
    const [, , , , salt, digest] = parts;

    await expect(verifyPassword('x', '')).resolves.toBe(false);
    await expect(verifyPassword('x', 'bcrypt$10$abc$def')).resolves.toBe(false);
    await expect(verifyPassword('x', `scrypt$1023$8$1$${salt}$${digest}`)).resolves.toBe(false);
    await expect(verifyPassword('x', `scrypt$16385$8$1$${salt}$${digest}`)).resolves.toBe(false);
    await expect(verifyPassword('x', `scrypt$131072$8$1$${salt}$${digest}`)).resolves.toBe(false);
    await expect(verifyPassword('x', `scrypt$16384$0$1$${salt}$${digest}`)).resolves.toBe(false);
    await expect(verifyPassword('x', `scrypt$16384$17$1$${salt}$${digest}`)).resolves.toBe(false);
    await expect(verifyPassword('x', `scrypt$16384$8$0$${salt}$${digest}`)).resolves.toBe(false);
    await expect(verifyPassword('x', `scrypt$16384$8$5$${salt}$${digest}`)).resolves.toBe(false);
    await expect(verifyPassword('x', `scrypt$16384$8$1$not-hex$${digest}`)).resolves.toBe(false);
    await expect(verifyPassword('x', `scrypt$16384$8$1$abc$${digest}`)).resolves.toBe(false);
    await expect(verifyPassword('x', `scrypt$16384$8$1$${salt}$abcd`)).resolves.toBe(false);
  });

  it('caches a valid dummy password hash', async () => {
    const first = await getDummyPasswordHash();
    const second = await getDummyPasswordHash();
    expect(first).toBe(second);
    expect(first.startsWith('scrypt$')).toBe(true);
    expect(await verifyPassword('definitely-not-the-dummy-password', first)).toBe(false);
  });
});
