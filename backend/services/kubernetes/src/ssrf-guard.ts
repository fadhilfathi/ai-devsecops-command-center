/**
 * SSRF guard for cluster `server` URLs.
 *
 * The `server` field points *this service* at an arbitrary host, so a
 * malicious or careless value can be used to make kubernetes-service
 * issue requests to internal infrastructure (cloud metadata endpoints,
 * loopback, etc). Policy:
 *
 *   - https only (plaintext http is never accepted for a real cluster).
 *   - link-local / cloud-metadata addresses (169.254.0.0/16, the AWS
 *     EKS Fargate IPv6 metadata address fd00:ec2::254) are always
 *     rejected — there is no legitimate reason for a cluster API server
 *     to live there.
 *   - RFC1918 private ranges (10/8, 172.16/12, 192.168/16) and IPv6
 *     unique-local addresses are allowed by default: on-prem/private
 *     cluster API servers are the common case.
 *   - loopback is rejected by default (a real cluster is never on
 *     localhost) unless `AICC_K8S_ALLOW_PRIVATE_API=true`, which also
 *     covers local dev against a port-forwarded/kind API server.
 *
 * `checkServerUrl` only classifies IP literals — a DNS hostname is
 * passed through unclassified. `checkServerUrlDns` (below) resolves
 * hostnames and applies the same policy to every returned address.
 */
import { isIP, type LookupFunction } from 'node:net';
import { lookup as dnsLookup } from 'node:dns/promises';
import * as https from 'node:https';
import type { LookupAddress, LookupOptions } from 'node:dns';
import {
  ResponseContext,
  SelfDecodingBody,
  wrapHttpLibrary,
  type HttpLibrary,
  type RequestContext,
} from '@kubernetes/client-node';

export type ServerUrlCheckResult = { ok: true } | { ok: false; reason: string };

/** Thrown when an outbound request is blocked by the SSRF policy at connect or response time. */
export class SsrfBlockedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SsrfBlockedError';
  }
}

function stripBracketsAndZone(address: string): string {
  const unbracketed = address.replace(/^\[|\]$/g, '');
  const zoneIdx = unbracketed.indexOf('%');
  return zoneIdx === -1 ? unbracketed : unbracketed.slice(0, zoneIdx);
}

function ipv4Octets(host: string): number[] | undefined {
  const octets = host.split('.').map(Number);
  if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return undefined;
  }
  return octets;
}

type IpClass = 'loopback' | 'link-local' | 'metadata' | 'blocked' | 'private' | 'public';

function classifyIpv4(host: string): IpClass {
  const octets = ipv4Octets(host);
  if (!octets) return 'blocked';
  const [a, b, c, d] = octets as [number, number, number, number];
  // 0.0.0.0/8 is "this host": connecting to it reaches localhost.
  if (a === 0) return 'loopback';
  if (a === 127) return 'loopback';
  if (a === 169 && b === 254) return 'link-local';
  // Azure WireServer / host metadata endpoint.
  if (a === 168 && b === 63 && c === 129 && d === 16) return 'metadata';
  // Alibaba Cloud metadata endpoint sits inside the CGNAT range.
  if (a === 100 && b === 100 && c === 100 && d === 200) return 'metadata';
  // Multicast (224.0.0.0/4) and reserved/broadcast (240.0.0.0/4).
  if (a >= 224) return 'blocked';
  if (a === 100 && b >= 64 && b <= 127) return 'private';
  if (a === 10) return 'private';
  if (a === 172 && b >= 16 && b <= 31) return 'private';
  if (a === 192 && b === 168) return 'private';
  return 'public';
}

/**
 * Parses an IPv6 literal (compressed, uncompressed, or with trailing dotted-quad IPv4)
 * into eight 16-bit big-endian words. Returns undefined if malformed.
 */
function parseIpv6Words(host: string): number[] | undefined {
  let h = stripBracketsAndZone(host).toLowerCase();
  if (!h) return undefined;

  // Handle trailing dotted-quad IPv4 (e.g. ::ffff:169.254.169.254)
  const lastColon = h.lastIndexOf(':');
  if (lastColon !== -1 && h.slice(lastColon + 1).includes('.')) {
    const octets = ipv4Octets(h.slice(lastColon + 1));
    if (!octets) return undefined;
    const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
    const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
    h = `${h.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const parts = h.split('::');
  if (parts.length > 2) return undefined;

  const parseGroups = (segment: string): number[] | undefined => {
    if (!segment) return [];
    const groups = segment.split(':');
    const out: number[] = [];
    for (const g of groups) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return undefined;
      out.push(parseInt(g, 16));
    }
    return out;
  };

  if (parts.length === 1) {
    const words = parseGroups(parts[0]!);
    return words && words.length === 8 ? words : undefined;
  }

  const head = parseGroups(parts[0]!);
  const tail = parseGroups(parts[1]!);
  if (!head || !tail) return undefined;
  const missing = 8 - head.length - tail.length;
  if (missing < 1) return undefined;
  return [...head, ...new Array<number>(missing).fill(0), ...tail];
}

function classifyIpv6(host: string): IpClass {
  const w = parseIpv6Words(host);
  if (!w) return 'blocked';

  const w0 = w[0]!;
  const w1 = w[1]!;
  const w2 = w[2]!;
  const w3 = w[3]!;
  const w4 = w[4]!;
  const w5 = w[5]!;
  const w6 = w[6]!;
  const w7 = w[7]!;

  // :: (unspecified) and ::1 (loopback)
  if (w0 === 0 && w1 === 0 && w2 === 0 && w3 === 0 && w4 === 0 && w5 === 0 && w6 === 0) {
    if (w7 === 0 || w7 === 1) return 'loopback';
  }

  // AWS EKS Fargate / IMDSv6 metadata address: fd00:ec2::254
  if (
    w0 === 0xfd00 &&
    w1 === 0x0ec2 &&
    w2 === 0 &&
    w3 === 0 &&
    w4 === 0 &&
    w5 === 0 &&
    w6 === 0 &&
    w7 === 0x0254
  ) {
    return 'metadata';
  }

  // fe80::/10 link-local
  if ((w0 & 0xffc0) === 0xfe80) return 'link-local';

  // ff00::/8 multicast
  if ((w0 & 0xff00) === 0xff00) return 'blocked';

  // Embedded IPv4 prefixes:
  // - ::ffff:0:0/96 (IPv4-mapped)
  // - ::ffff:0:0:0/96 (SIIT IPv4-translated)
  // - ::/96 (IPv4-compatible, :: and ::1 already handled above)
  // - 64:ff9b::/96 (well-known NAT64)
  // - 64:ff9b:1::/48 (local-use NAT64, RFC 8215)
  const isIpv4Mapped = w0 === 0 && w1 === 0 && w2 === 0 && w3 === 0 && w4 === 0 && w5 === 0xffff;
  const isSiit = w0 === 0 && w1 === 0 && w2 === 0 && w3 === 0 && w4 === 0xffff && w5 === 0;
  const isIpv4Compat = w0 === 0 && w1 === 0 && w2 === 0 && w3 === 0 && w4 === 0 && w5 === 0;
  const isNat64WellKnown =
    w0 === 0x0064 && w1 === 0xff9b && w2 === 0 && w3 === 0 && w4 === 0 && w5 === 0;
  const isNat64Local = w0 === 0x0064 && w1 === 0xff9b && w2 === 0x0001;

  if (isIpv4Mapped || isSiit || isIpv4Compat || isNat64WellKnown || isNat64Local) {
    const v4 = `${w6 >> 8}.${w6 & 0xff}.${w7 >> 8}.${w7 & 0xff}`;
    return classifyIpv4(v4);
  }

  // fc00::/7 unique-local (private)
  if ((w0 & 0xfe00) === 0xfc00) return 'private';

  return 'public';
}

/** Classifies an IP literal (v4 or v6); returns undefined if it's not an IP. */
function classifyAddress(address: string): IpClass | undefined {
  const bare = stripBracketsAndZone(address);
  const version = isIP(bare);
  if (version === 4) return classifyIpv4(bare);
  if (version === 6) return classifyIpv6(bare);
  return undefined;
}

/** Shared policy decision for a classified address kind. undefined = allowed. */
function policyReasonFor(kind: IpClass, opts: ServerUrlCheckOptions): string | undefined {
  if (kind === 'link-local' || kind === 'metadata') {
    return 'link-local/metadata addresses are not allowed';
  }
  if (kind === 'blocked') {
    return 'multicast/reserved addresses are not allowed';
  }
  if (kind === 'loopback' && !opts.allowPrivateApi) {
    return 'loopback addresses are not allowed unless AICC_K8S_ALLOW_PRIVATE_API=true';
  }
  return undefined;
}

/** Injectable hostname resolver so callers/tests don't have to hit real DNS. */
export type HostnameResolver = (hostname: string) => Promise<{ address: string }[]>;

async function defaultResolver(hostname: string): Promise<{ address: string }[]> {
  return dnsLookup(hostname, { all: true });
}

export interface ServerUrlCheckOptions {
  /** AICC_K8S_ALLOW_PRIVATE_API — allow loopback addresses. Never widens link-local/metadata. */
  allowPrivateApi: boolean;
  /** Defaults to `node:dns/promises` `lookup`. Override in tests to avoid real DNS. */
  resolveHostname?: HostnameResolver;
}

/** Validates a cluster `server` URL against the SSRF policy above (IP literals only). */
export function checkServerUrl(rawUrl: string, opts: ServerUrlCheckOptions): ServerUrlCheckResult {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return { ok: false, reason: 'invalid server URL' };
  }
  if (url.protocol !== 'https:') {
    return { ok: false, reason: 'server URL must use https' };
  }

  // WHATWG URL keeps the brackets on an IPv6 hostname (`[::1]`); `net.isIP`
  // requires the bare address.
  const host = url.hostname.replace(/^\[|\]$/g, '');
  const kind = classifyAddress(host);
  if (kind) {
    const reason = policyReasonFor(kind, opts);
    if (reason) return { ok: false, reason };
  }
  return { ok: true };
}

/**
 * DNS-resolving SSRF check.
 *
 * `checkServerUrl` lets a DNS hostname through unclassified, and even a
 * hostname that resolves to a safe address at validation time can be
 * repointed at 169.254.169.254 / loopback afterwards (DNS rebinding).
 * This resolves the hostname and applies the same policy to *every*
 * returned address, rejecting if any one of them is forbidden or
 * unrecognized. Meant to be run at create/test-connection time as fast-fail
 * input validation; connect-time enforcement is handled by
 * `createSsrfSafeLookup` / `createSsrfSafeHttpLibrary` below.
 */
export async function checkServerUrlDns(
  rawUrl: string,
  opts: ServerUrlCheckOptions,
): Promise<ServerUrlCheckResult> {
  const literal = checkServerUrl(rawUrl, opts);
  if (!literal.ok) return literal;

  const host = stripBracketsAndZone(new URL(rawUrl).hostname);
  if (isIP(host)) return { ok: true }; // already classified by checkServerUrl above

  const resolve = opts.resolveHostname ?? defaultResolver;
  let addresses: { address: string }[];
  try {
    addresses = await resolve(host);
  } catch {
    return { ok: false, reason: 'failed to resolve server hostname' };
  }
  if (addresses.length === 0) {
    return { ok: false, reason: 'server hostname did not resolve to any address' };
  }
  for (const { address } of addresses) {
    const kind = classifyAddress(address);
    if (!kind) {
      return { ok: false, reason: 'server hostname resolved to an unrecognized address' };
    }
    const reason = policyReasonFor(kind, opts);
    if (reason) return { ok: false, reason };
  }
  return { ok: true };
}

/**
 * Resolves `hostname` and validates every returned address against the SSRF
 * policy. Returns normalized `{ address, family }` entries or throws
 * `SsrfBlockedError`.
 */
async function resolveAndValidate(
  hostname: string,
  opts: ServerUrlCheckOptions,
): Promise<LookupAddress[]> {
  const bareHost = stripBracketsAndZone(hostname);
  const literalVersion = isIP(bareHost);
  if (literalVersion) {
    const kind = classifyAddress(bareHost);
    if (!kind) {
      throw new SsrfBlockedError('server hostname resolved to an unrecognized address');
    }
    const reason = policyReasonFor(kind, opts);
    if (reason) throw new SsrfBlockedError(reason);
    return [{ address: bareHost, family: literalVersion as 4 | 6 }];
  }

  const resolve = opts.resolveHostname ?? defaultResolver;
  let addresses: { address: string }[];
  try {
    addresses = await resolve(hostname);
  } catch {
    throw new SsrfBlockedError('failed to resolve server hostname');
  }
  if (addresses.length === 0) {
    throw new SsrfBlockedError('server hostname did not resolve to any address');
  }

  const validated: LookupAddress[] = [];
  for (const { address } of addresses) {
    const bare = stripBracketsAndZone(address);
    const kind = classifyAddress(bare);
    if (!kind) {
      throw new SsrfBlockedError('server hostname resolved to an unrecognized address');
    }
    const reason = policyReasonFor(kind, opts);
    if (reason) throw new SsrfBlockedError(reason);
    const family = isIP(bare);
    if (family !== 4 && family !== 6) {
      throw new SsrfBlockedError('server hostname resolved to an unrecognized address');
    }
    validated.push({ address: bare, family });
  }
  return validated;
}

/**
 * Connect-time `net.LookupFunction` that validates every resolved IP right
 * before the TCP socket connects, eliminating DNS-rebinding TOCTOU.
 * Supports both Node 22 `{ all: true }` (Happy Eyeballs / `autoSelectFamily`)
 * and single-address callbacks.
 */
export function createSsrfSafeLookup(opts: ServerUrlCheckOptions): LookupFunction {
  return (hostname, options, callback) => {
    const wantsAll =
      typeof options === 'object' && options !== null && (options as LookupOptions).all === true;

    void resolveAndValidate(hostname, opts).then(
      (validated) => {
        if (wantsAll) {
          (callback as (err: NodeJS.ErrnoException | null, addresses: LookupAddress[]) => void)(
            null,
            validated,
          );
        } else {
          const first = validated[0]!;
          callback(null, first.address, first.family);
        }
      },
      (err: unknown) => {
        const error = err instanceof Error ? err : new SsrfBlockedError(String(err));
        callback(error as NodeJS.ErrnoException, '', 4);
      },
    );
  };
}

export interface SsrfHttpLibraryOptions {
  ca?: Buffer;
  rejectUnauthorized: boolean;
  ssrf: ServerUrlCheckOptions;
  timeoutMs?: number;
}

/**
 * `@kubernetes/client-node` `HttpLibrary` backed by Node's built-in `node:https`
 * with a dedicated SSRF-pinned `https.Agent`:
 *
 * - Rejects any non-`https:` URL.
 * - Enforces `createSsrfSafeLookup` at socket connect time (`keepAlive: false`).
 * - Ignores any `agent` attached by `KubeConfig.applySecurityAuthentication` and
 *   ignores `HTTP_PROXY`/`HTTPS_PROXY` environment variables.
 * - Explicitly sets `rejectUnauthorized` (immune to ambient env overrides).
 * - Rejects HTTP 3xx responses with `SsrfBlockedError` (never follows redirects).
 */
export function createSsrfSafeHttpLibrary(opts: SsrfHttpLibraryOptions): HttpLibrary {
  const agent = new https.Agent({
    ca: opts.ca,
    rejectUnauthorized: opts.rejectUnauthorized,
    lookup: createSsrfSafeLookup(opts.ssrf),
    keepAlive: false,
  });

  return wrapHttpLibrary({
    send: (request: RequestContext): Promise<ResponseContext> =>
      new Promise<ResponseContext>((resolve, reject) => {
        let parsed: URL;
        try {
          parsed = new URL(request.getUrl());
        } catch {
          reject(new SsrfBlockedError('invalid server URL'));
          return;
        }
        if (parsed.protocol !== 'https:') {
          reject(new SsrfBlockedError('server URL must use https'));
          return;
        }

        const headers: Record<string, string> = { ...request.getHeaders() };
        const req = https.request(
          parsed,
          {
            method: request.getHttpMethod().toString(),
            headers,
            agent,
            signal: request.getSignal(),
            timeout: opts.timeoutMs,
          },
          (res) => {
            const status = res.statusCode ?? 0;
            if (status >= 300 && status < 400) {
              res.destroy();
              reject(new SsrfBlockedError('cluster API server returned an unexpected redirect'));
              return;
            }

            const chunks: Buffer[] = [];
            res.on('data', (chunk: Buffer | string) => {
              chunks.push(typeof chunk === 'string' ? Buffer.from(chunk) : chunk);
            });
            res.on('error', (err) => {
              reject(err);
            });
            res.on('end', () => {
              const respHeaders: Record<string, string> = {};
              for (const [k, v] of Object.entries(res.headers)) {
                if (v === undefined) continue;
                respHeaders[k] = Array.isArray(v) ? v.join(', ') : v;
              }
              const body = new SelfDecodingBody(Promise.resolve(Buffer.concat(chunks)));
              resolve(new ResponseContext(status, respHeaders, body));
            });
          },
        );

        req.on('timeout', () => {
          req.destroy(new Error('request timed out'));
        });
        req.on('error', (err) => {
          reject(err);
        });

        const body = request.getBody();
        if (body === undefined) {
          req.end();
        } else if (typeof body === 'string') {
          req.end(body);
        } else if (body instanceof URLSearchParams) {
          req.end(body.toString());
        } else {
          // FormData stream
          body.pipe(req);
        }
      }),
  });
}
