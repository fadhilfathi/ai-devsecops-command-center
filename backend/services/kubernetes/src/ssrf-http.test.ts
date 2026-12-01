import { describe, test, expect } from 'vitest';
import * as https from 'node:https';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { HttpMethod, RequestContext } from '@kubernetes/client-node';
import { createLogger } from '@aicc/shared';
import {
  createSsrfSafeHttpLibrary,
  SsrfBlockedError,
  type HostnameResolver,
} from './ssrf-guard.js';
import { LiveProvider } from './providers/live.provider.js';
import { buildClusterRepository } from './repositories/cluster.repository.js';

function createEphemeralSelfSignedCert(): { key: Buffer; cert: Buffer } {
  const dir = mkdtempSync(join(tmpdir(), 'aicc-ssrf-test-'));
  const keyPath = join(dir, 'key.pem');
  const certPath = join(dir, 'cert.pem');
  try {
    execFileSync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-keyout',
        keyPath,
        '-out',
        certPath,
        '-days',
        '1',
        '-nodes',
        '-subj',
        '/CN=localhost',
      ],
      { stdio: 'ignore' },
    );
    return {
      key: readFileSync(keyPath),
      cert: readFileSync(certPath),
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe('createSsrfSafeHttpLibrary & defaultClientFactory', () => {
  test('rejects HTTP 302 redirect to metadata endpoint without following it', async () => {
    const { key, cert } = createEphemeralSelfSignedCert();
    let requestCount = 0;
    const server = https.createServer({ key, cert }, (_req, res) => {
      requestCount += 1;
      res.writeHead(302, { Location: 'https://169.254.169.254/latest/meta-data/' });
      res.end();
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;

    try {
      const httpApi = createSsrfSafeHttpLibrary({
        rejectUnauthorized: false,
        ssrf: {
          allowPrivateApi: true,
          resolveHostname: async () => [{ address: '127.0.0.1' }],
        },
      });

      const req = new RequestContext(`https://localhost:${port}/version`, HttpMethod.GET);
      await expect(httpApi.send(req).toPromise()).rejects.toThrow(SsrfBlockedError);
      expect(requestCount).toBe(1);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  test('rejects non-https URLs with SsrfBlockedError', async () => {
    const httpApi = createSsrfSafeHttpLibrary({
      rejectUnauthorized: true,
      ssrf: {
        allowPrivateApi: false,
        resolveHostname: async () => [{ address: '203.0.113.10' }],
      },
    });
    const req = new RequestContext('http://api.example.test/version', HttpMethod.GET);
    await expect(httpApi.send(req).toPromise()).rejects.toThrow(SsrfBlockedError);
  });

  test('defaultClientFactory blocks DNS rebinding at socket dial time', async () => {
    let calls = 0;
    const rebindingResolver: HostnameResolver = async () => {
      calls += 1;
      // Call #1: assertServerAllowed passes with public IP
      // Call #2: socket dial lookup rebinds to cloud metadata IP
      return calls === 1 ? [{ address: '203.0.113.10' }] : [{ address: '169.254.169.254' }];
    };

    const logger = createLogger({ service: 'test', version: '0.0.0', level: 'silent' });
    const provider = new LiveProvider({
      clusters: buildClusterRepository(),
      logger,
      resolveHostname: rebindingResolver,
    });

    const res = await provider.testConnection({
      server: 'https://rebind.attacker.example',
      token: 'test-token',
    });

    expect(res.ok).toBe(false);
    expect(res.message).toMatch(/link-local\/metadata/);
    expect(calls).toBeGreaterThanOrEqual(2);
  });
});
