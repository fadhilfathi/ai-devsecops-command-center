import { afterEach, expect, test } from 'vitest';
import { CryptoConfigError, encryptSecret, generateKey, parseKeyring } from '@aicc/shared/crypto';
import { buildServer } from '../index.js';
import { resolveToken } from './integrations.js';

const pastedKey = Buffer.from('k'.repeat(32)).toString('base64');
const validKeyring = parseKeyring(`v1:${generateKey()}`);

const restored: Array<() => void> = [];
afterEach(() => {
  while (restored.length > 0) restored.pop()!();
});

function trackEnv(name: string, value: string | undefined): void {
  const prev = process.env[name];
  if (value === undefined) delete process.env[name];
  else process.env[name] = value;
  restored.push(() => {
    if (prev === undefined) delete process.env[name];
    else process.env[name] = prev;
  });
}

test('a malformed AICC_CREDENTIAL_KEYS fails closed at boot without leaking key material', async () => {
  trackEnv('AICC_CREDENTIAL_KEYS', pastedKey);
  try {
    await buildServer();
    expect.unreachable('expected buildServer to reject malformed AICC_CREDENTIAL_KEYS');
  } catch (err) {
    expect(err).toBeInstanceOf(CryptoConfigError);
    expect((err as Error).message).not.toContain(pastedKey);
  }
});

test('resolveToken decrypts ciphertext with active keyring and rejects plaintext', () => {
  const ciphertext = encryptSecret(validKeyring, 'ghp_secret_value');
  expect(resolveToken(ciphertext, validKeyring, 'development')).toBe('ghp_secret_value');
  expect(resolveToken(ciphertext, validKeyring, 'production')).toBe('ghp_secret_value');

  // Active keyring never accepts plaintext tokens (allowPlaintext: false).
  expect(() => resolveToken('ghp_plaintext_token', validKeyring, 'development')).toThrow(
    /credential could not be decrypted/,
  );
  expect(() => resolveToken('ghp_plaintext_token', validKeyring, 'production')).toThrow(
    /credential could not be decrypted/,
  );
});

test('resolveToken rejects plaintext in production even if keyring is missing', () => {
  expect(() => resolveToken('ghp_plaintext_token', undefined, 'production')).toThrow(
    /credential could not be decrypted/,
  );
});

test('resolveToken allows plaintext in non-production opt-in mode but rejects undecryptable envelopes', () => {
  expect(resolveToken('ghp_dev_token', undefined, 'development')).toBe('ghp_dev_token');
  const ciphertext = encryptSecret(validKeyring, 'ghp_secret_value');
  expect(() => resolveToken(ciphertext, undefined, 'development')).toThrow(
    /credential could not be decrypted/,
  );
});
