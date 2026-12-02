import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  createCipherKeyring,
  decryptSecret,
  encryptSecret,
  generateKey,
  isEncryptedSecret,
  loadCredentialKeyring,
  parseKeyring,
  CryptoConfigError,
  DecryptError,
} from './index.js';

const KEY_A = generateKey();
const KEY_B = generateKey();

describe('parseKeyring', () => {
  it('parses a single key entry, first entry active', () => {
    const kr = parseKeyring(`v1:${KEY_A}`);
    expect(kr.activeKeyId).toBe('v1');
    expect(kr.keys.size).toBe(1);
  });

  it('parses multiple entries and keeps the first as active', () => {
    const kr = parseKeyring(`v2:${KEY_B},v1:${KEY_A}`);
    expect(kr.activeKeyId).toBe('v2');
    expect(kr.keys.size).toBe(2);
  });

  it('rejects a key of the wrong length', () => {
    expect(() => parseKeyring('v1:dG9vc2hvcnQ=')).toThrow(CryptoConfigError);
  });

  it('rejects malformed entries', () => {
    expect(() => parseKeyring('not-a-valid-entry')).toThrow(CryptoConfigError);
  });

  it('rejects an empty value', () => {
    expect(() => parseKeyring('')).toThrow(CryptoConfigError);
  });
});

describe('createCipherKeyring', () => {
  it('rejects when activeKeyId is not in keys', () => {
    expect(() =>
      createCipherKeyring({ keys: { v1: Buffer.from(KEY_A, 'base64') }, activeKeyId: 'v2' }),
    ).toThrow(CryptoConfigError);
  });
});

describe('encryptSecret / decryptSecret', () => {
  it('round-trips a value', () => {
    const kr = parseKeyring(`v1:${KEY_A}`);
    const ct = encryptSecret(kr, 'super-secret-token');
    expect(ct).not.toContain('super-secret-token');
    expect(decryptSecret(kr, ct)).toBe('super-secret-token');
  });

  it('detects tampering', () => {
    const kr = parseKeyring(`v1:${KEY_A}`);
    const ct = encryptSecret(kr, 'super-secret-token');
    const parts = ct.split('.');
    // flip a byte in the ciphertext segment
    const ctBuf = Buffer.from(parts[4]!, 'base64');
    ctBuf[0] = ctBuf[0]! ^ 0xff;
    parts[4] = ctBuf.toString('base64');
    expect(() => decryptSecret(kr, parts.join('.'))).toThrow(DecryptError);
  });

  it('throws on unknown key id', () => {
    const kr1 = parseKeyring(`v1:${KEY_A}`);
    const kr2 = parseKeyring(`v2:${KEY_B}`);
    const ct = encryptSecret(kr1, 'value');
    expect(() => decryptSecret(kr2, ct)).toThrow(DecryptError);
  });

  it('supports rotation: decrypts old ciphertexts after the active key changes', () => {
    const krOld = parseKeyring(`v1:${KEY_A}`);
    const ct = encryptSecret(krOld, 'value');
    const krNew = parseKeyring(`v2:${KEY_B},v1:${KEY_A}`);
    expect(krNew.activeKeyId).toBe('v2');
    expect(decryptSecret(krNew, ct)).toBe('value');
    const ctNew = encryptSecret(krNew, 'value2');
    expect(ctNew.split('.')[1]).toBe('v2');
  });

  it('rejects malformed input', () => {
    const kr = parseKeyring(`v1:${KEY_A}`);
    expect(() => decryptSecret(kr, 'not-a-ciphertext')).toThrow(DecryptError);
  });

  it('rejects plaintext unless explicitly allowed', () => {
    const kr = parseKeyring(`v1:${KEY_A}`);
    expect(() => decryptSecret(kr, 'plain-old-token')).toThrow(DecryptError);
    expect(decryptSecret(kr, 'plain-old-token', { allowPlaintext: true })).toBe('plain-old-token');
  });

  it('isEncryptedSecret distinguishes envelopes from plaintext', () => {
    const kr = parseKeyring(`v1:${KEY_A}`);
    const ct = encryptSecret(kr, 'ghp_test');
    expect(isEncryptedSecret(ct)).toBe(true);
    expect(isEncryptedSecret('ghp_test')).toBe(false);
    expect(isEncryptedSecret('v1.k1.short.tag.ct')).toBe(false);
    expect(isEncryptedSecret('v2.k1.a.b.c')).toBe(false);
  });
});

describe('loadCredentialKeyring', () => {
  let prevKeys: string | undefined;
  let prevAllow: string | undefined;

  beforeEach(() => {
    prevKeys = process.env.AICC_CREDENTIAL_KEYS;
    prevAllow = process.env.AICC_ALLOW_PLAINTEXT_CREDENTIALS;
    delete process.env.AICC_CREDENTIAL_KEYS;
    delete process.env.AICC_ALLOW_PLAINTEXT_CREDENTIALS;
  });

  afterEach(() => {
    if (prevKeys === undefined) delete process.env.AICC_CREDENTIAL_KEYS;
    else process.env.AICC_CREDENTIAL_KEYS = prevKeys;
    if (prevAllow === undefined) delete process.env.AICC_ALLOW_PLAINTEXT_CREDENTIALS;
    else process.env.AICC_ALLOW_PLAINTEXT_CREDENTIALS = prevAllow;
  });

  it('throws in production when unset', () => {
    const logger = { warn: vi.fn() };
    expect(() => loadCredentialKeyring('production', logger)).toThrow(CryptoConfigError);
    expect(logger.warn).not.toHaveBeenCalled();
  });

  it('still throws in production when unset even with AICC_ALLOW_PLAINTEXT_CREDENTIALS=1', () => {
    process.env.AICC_ALLOW_PLAINTEXT_CREDENTIALS = '1';
    const logger = { warn: vi.fn() };
    expect(() => loadCredentialKeyring('production', logger)).toThrow(CryptoConfigError);
    expect(logger.warn).not.toHaveBeenCalled();
  });

  it('throws with actionable message in development when unset without opt-in', () => {
    const logger = { warn: vi.fn() };
    expect(() => loadCredentialKeyring('development', logger)).toThrow(CryptoConfigError);
    try {
      loadCredentialKeyring('development', logger);
    } catch (err) {
      const msg = (err as Error).message;
      expect(msg).toContain('randomBytes(32)');
      expect(msg).toContain('AICC_ALLOW_PLAINTEXT_CREDENTIALS=1');
    }
    expect(logger.warn).not.toHaveBeenCalled();
  });

  it.each(['1', 'true'])(
    'returns undefined and logs a warning in development when unset with AICC_ALLOW_PLAINTEXT_CREDENTIALS=%s',
    (optIn) => {
      process.env.AICC_ALLOW_PLAINTEXT_CREDENTIALS = optIn;
      const logger = { warn: vi.fn() };
      expect(loadCredentialKeyring('development', logger)).toBeUndefined();
      expect(logger.warn).toHaveBeenCalledTimes(1);
    },
  );

  it('throws without leaking key material on malformed AICC_CREDENTIAL_KEYS even with plaintext opt-in', () => {
    process.env.AICC_ALLOW_PLAINTEXT_CREDENTIALS = '1';
    const logger = { warn: vi.fn() };

    // Old 27-byte placeholder from .env.example
    process.env.AICC_CREDENTIAL_KEYS = 'v1:change-me-generate-a-real-32-byte-base64-key';
    expect(() => loadCredentialKeyring('development', logger)).toThrow(CryptoConfigError);

    // Raw secret pasted without keyId prefix
    const rawSecret = 'SUPER_SECRET_RAW_MATERIAL_DO_NOT_LEAK_1234567890';
    process.env.AICC_CREDENTIAL_KEYS = rawSecret;
    try {
      loadCredentialKeyring('development', logger);
      expect.unreachable('expected CryptoConfigError');
    } catch (err) {
      expect(err).toBeInstanceOf(CryptoConfigError);
      expect((err as Error).message).not.toContain(rawSecret);
    }
    expect(logger.warn).not.toHaveBeenCalled();
  });

  it.each(['development', 'production'])(
    'returns parsed Keyring in %s when AICC_CREDENTIAL_KEYS is valid',
    (env) => {
      process.env.AICC_CREDENTIAL_KEYS = `v1:${KEY_A}`;
      const logger = { warn: vi.fn() };
      const kr = loadCredentialKeyring(env, logger);
      expect(kr).toBeDefined();
      expect(kr?.activeKeyId).toBe('v1');
      expect(kr?.keys.size).toBe(1);
      expect(logger.warn).not.toHaveBeenCalled();
    },
  );
});
