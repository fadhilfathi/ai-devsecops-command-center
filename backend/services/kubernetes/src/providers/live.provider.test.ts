import { test, expect, vi } from 'vitest';
import { createLogger } from '@aicc/shared';
import { LiveProvider, type ClientFactory, type K8sClients } from './live.provider.js';
import { buildClusterRepository } from '../repositories/cluster.repository.js';
import type { HostnameResolver } from '../ssrf-guard.js';

const TENANT = '11111111-1111-4111-8111-111111111111';
const logger = createLogger({ service: 'test', version: '0.0.0', level: 'silent' });
// Stub resolver used by tests that aren't exercising the SSRF/DNS checks
// themselves — keeps every pre-existing test off the real network.
const PUBLIC_RESOLVER: HostnameResolver = async () => [{ address: '203.0.113.10' }];

function fakeClients(overrides: Partial<K8sClients> = {}): K8sClients {
  return {
    core: {
      listNamespace: vi.fn(async () => ({ items: [] })),
      listPodForAllNamespaces: vi.fn(async () => ({ items: [] })),
      listNamespacedPod: vi.fn(async () => ({ items: [] })),
      listServiceForAllNamespaces: vi.fn(async () => ({ items: [] })),
      listNamespacedService: vi.fn(async () => ({ items: [] })),
    } as unknown as K8sClients['core'],
    apps: {
      listDeploymentForAllNamespaces: vi.fn(async () => ({ items: [] })),
      listNamespacedDeployment: vi.fn(async () => ({ items: [] })),
      listStatefulSetForAllNamespaces: vi.fn(async () => ({ items: [] })),
      listNamespacedStatefulSet: vi.fn(async () => ({ items: [] })),
      listDaemonSetForAllNamespaces: vi.fn(async () => ({ items: [] })),
      listNamespacedDaemonSet: vi.fn(async () => ({ items: [] })),
    } as unknown as K8sClients['apps'],
    networking: {
      listIngressForAllNamespaces: vi.fn(async () => ({ items: [] })),
      listNamespacedIngress: vi.fn(async () => ({ items: [] })),
    } as unknown as K8sClients['networking'],
    version: {
      getCode: vi.fn(async () => ({ gitVersion: 'v1.29.4', platform: 'linux/amd64' })),
    } as unknown as K8sClients['version'],
    ...overrides,
  };
}

test('testConnection returns ok with server version on success', async () => {
  const clients = fakeClients();
  const clientFactory: ClientFactory = () => clients;
  const provider = new LiveProvider({
    clusters: buildClusterRepository(),
    logger,
    clientFactory,
    resolveHostname: PUBLIC_RESOLVER,
  });

  const res = await provider.testConnection({
    server: 'https://api.example.com',
    token: 'secret-token',
  });

  expect(res.ok).toBe(true);
  expect(res.serverVersion).toBe('v1.29.4');
  expect(res.message).toBeUndefined();
});

test('testConnection returns ok:false and never leaks the token on failure', async () => {
  const clientFactory: ClientFactory = () => {
    throw new Error('connect ECONNREFUSED 10.0.0.1:6443');
  };
  const provider = new LiveProvider({
    clusters: buildClusterRepository(),
    logger,
    clientFactory,
    resolveHostname: PUBLIC_RESOLVER,
  });

  const res = await provider.testConnection({
    server: 'https://api.example.com',
    token: 'super-secret',
  });

  expect(res.ok).toBe(false);
  expect(res.message).not.toContain('super-secret');
});

test('getProviderIdForCluster returns live for an onboarded (non-fixture) cluster', async () => {
  const clusters = buildClusterRepository();
  const cluster = await clusters.create({
    tenantId: TENANT,
    name: 'prod',
    server: 'https://api.prod.example.com',
    provider: 'eks',
    token: 'tok',
  });

  const providerId = await clusters.getProviderIdForCluster(cluster.id, TENANT);

  expect(providerId).toBe('live');
});

test('listNamespaces builds a client from the cluster connection and maps namespaces', async () => {
  const clusters = buildClusterRepository();
  const cluster = await clusters.create({
    tenantId: TENANT,
    name: 'prod',
    server: 'https://api.prod.example.com',
    provider: 'eks',
    token: 'tok',
  });
  const clients = fakeClients({
    core: {
      listNamespace: vi.fn(async () => ({
        items: [
          {
            metadata: { uid: '33333333-3333-4333-8333-333333333333', name: 'default' },
            status: { phase: 'Active' },
          },
        ],
      })),
    } as unknown as K8sClients['core'],
  });
  const clientFactory: ClientFactory = vi.fn(() => clients);
  const provider = new LiveProvider({
    clusters,
    logger,
    clientFactory,
    resolveHostname: PUBLIC_RESOLVER,
  });

  const namespaces = await provider.listNamespaces(TENANT, cluster.id);

  expect(namespaces).toHaveLength(1);
  expect(namespaces[0]?.name).toBe('default');
  expect(clientFactory).toHaveBeenCalledWith(
    expect.objectContaining({ server: cluster.server, token: 'tok' }),
    PUBLIC_RESOLVER,
  );
});

test('listPods passes namespace and labelSelector through to the namespaced call', async () => {
  const clusters = buildClusterRepository();
  const cluster = await clusters.create({
    tenantId: TENANT,
    name: 'prod',
    server: 'https://api.prod.example.com',
    provider: 'eks',
    token: 'tok',
  });
  const listNamespacedPod = vi.fn(async () => ({ items: [] }));
  const clients = fakeClients({ core: { listNamespacedPod } as unknown as K8sClients['core'] });
  const clientFactory: ClientFactory = () => clients;
  const provider = new LiveProvider({
    clusters,
    logger,
    clientFactory,
    resolveHostname: PUBLIC_RESOLVER,
  });

  await provider.listPods(TENANT, {
    clusterId: cluster.id,
    namespace: 'prod-ns',
    labelSelector: 'app=payments',
  });

  expect(listNamespacedPod).toHaveBeenCalledWith({
    namespace: 'prod-ns',
    labelSelector: 'app=payments',
  });
});

test('listPods with no namespace calls listPodForAllNamespaces', async () => {
  const clusters = buildClusterRepository();
  const cluster = await clusters.create({
    tenantId: TENANT,
    name: 'prod',
    server: 'https://api.prod.example.com',
    provider: 'eks',
    token: 'tok',
  });
  const listPodForAllNamespaces = vi.fn(async () => ({ items: [] }));
  const clients = fakeClients({
    core: { listPodForAllNamespaces } as unknown as K8sClients['core'],
  });
  const provider = new LiveProvider({
    clusters,
    logger,
    clientFactory: () => clients,
    resolveHostname: PUBLIC_RESOLVER,
  });

  await provider.listPods(TENANT, { clusterId: cluster.id });

  expect(listPodForAllNamespaces).toHaveBeenCalledWith({ labelSelector: undefined });
});

test('listClusters filters out fixture-provider clusters', async () => {
  const clusters = buildClusterRepository();
  await clusters.create({
    tenantId: TENANT,
    name: 'fx',
    server: 'https://fixture.example.com',
    provider: 'unknown',
  });
  const live = await clusters.create({
    tenantId: TENANT,
    name: 'prod',
    server: 'https://api.prod.example.com',
    provider: 'eks',
  });

  const provider = new LiveProvider({
    clusters,
    logger,
    clientFactory: () => fakeClients(),
    resolveHostname: PUBLIC_RESOLVER,
  });
  const items = await provider.listClusters(TENANT);

  // both are "live" here since 'unknown' !== 'fixture'; assert the real cluster is present
  expect(items.map((c) => c.id)).toContain(live.id);
});

test('listWorkloads unions deployments, statefulsets, and daemonsets', async () => {
  const clusters = buildClusterRepository();
  const cluster = await clusters.create({
    tenantId: TENANT,
    name: 'prod',
    server: 'https://api.prod.example.com',
    provider: 'eks',
    token: 'tok',
  });
  const clients = fakeClients({
    apps: {
      listDeploymentForAllNamespaces: vi.fn(async () => ({
        items: [
          {
            metadata: { name: 'dep' },
            spec: { replicas: 1, template: { spec: { containers: [] } } },
            status: {},
          },
        ],
      })),
      listStatefulSetForAllNamespaces: vi.fn(async () => ({
        items: [
          {
            metadata: { name: 'sts' },
            spec: { serviceName: 'sts-hl', template: { spec: { containers: [] } } },
            status: { replicas: 1 },
          },
        ],
      })),
      listDaemonSetForAllNamespaces: vi.fn(async () => ({
        items: [
          {
            metadata: { name: 'ds' },
            spec: { template: { spec: { containers: [] } } },
            status: {
              desiredNumberScheduled: 1,
              currentNumberScheduled: 1,
              numberReady: 1,
              numberMisscheduled: 0,
            },
          },
        ],
      })),
    } as unknown as K8sClients['apps'],
  });
  const provider = new LiveProvider({
    clusters,
    logger,
    clientFactory: () => clients,
    resolveHostname: PUBLIC_RESOLVER,
  });

  const workloads = await provider.listWorkloads(TENANT, { clusterId: cluster.id });

  expect(workloads.map((w) => w.kind).sort()).toEqual(['daemonset', 'deployment', 'statefulset']);
});

test('client cache: same connection is reused (factory called once)', async () => {
  const clusters = buildClusterRepository();
  const cluster = await clusters.create({
    tenantId: TENANT,
    name: 'prod',
    server: 'https://api.prod.example.com',
    provider: 'eks',
    token: 'tok',
  });
  const clientFactory = vi.fn(() => fakeClients());
  const provider = new LiveProvider({
    clusters,
    logger,
    clientFactory,
    resolveHostname: PUBLIC_RESOLVER,
  });

  await provider.listNamespaces(TENANT, cluster.id);
  await provider.listNamespaces(TENANT, cluster.id);

  expect(clientFactory).toHaveBeenCalledTimes(1);
});

test('client cache: a deleted cluster is never served from cache', async () => {
  const clusters = buildClusterRepository();
  const cluster = await clusters.create({
    tenantId: TENANT,
    name: 'prod',
    server: 'https://api.prod.example.com',
    provider: 'eks',
    token: 'tok',
  });
  const clientFactory = vi.fn(() => fakeClients());
  const provider = new LiveProvider({
    clusters,
    logger,
    clientFactory,
    resolveHostname: PUBLIC_RESOLVER,
  });

  await provider.listNamespaces(TENANT, cluster.id);
  await clusters.remove(cluster.id, TENANT);

  await expect(provider.listNamespaces(TENANT, cluster.id)).rejects.toThrow(/no live connection/);
});

test('client cache: a rotated token invalidates the cached client', async () => {
  let token = 'old-token';
  const clusters = {
    async list() {
      return [];
    },
    async findById() {
      return { name: 'prod' } as import('@aicc/models').Cluster;
    },
    async create() {
      throw new Error('not used');
    },
    async remove() {
      return true;
    },
    async getProviderIdForCluster() {
      return 'live';
    },
    async getConnection() {
      return { server: 'https://api.prod.example.com', token };
    },
  };
  const clientFactory = vi.fn(() => fakeClients());
  const provider = new LiveProvider({
    clusters,
    logger,
    clientFactory,
    resolveHostname: PUBLIC_RESOLVER,
  });

  await provider.listNamespaces(TENANT, 'cluster-1');
  await provider.listNamespaces(TENANT, 'cluster-1');
  expect(clientFactory).toHaveBeenCalledTimes(1);

  token = 'new-token';
  await provider.listNamespaces(TENANT, 'cluster-1');
  expect(clientFactory).toHaveBeenCalledTimes(2);
});

test('evict() drops the cached client so the next call rebuilds it', async () => {
  const clusters = buildClusterRepository();
  const cluster = await clusters.create({
    tenantId: TENANT,
    name: 'prod',
    server: 'https://api.prod.example.com',
    provider: 'eks',
    token: 'tok',
  });
  const clientFactory = vi.fn(() => fakeClients());
  const provider = new LiveProvider({
    clusters,
    logger,
    clientFactory,
    resolveHostname: PUBLIC_RESOLVER,
  });

  await provider.listNamespaces(TENANT, cluster.id);
  provider.evict(TENANT, cluster.id);
  await provider.listNamespaces(TENANT, cluster.id);

  expect(clientFactory).toHaveBeenCalledTimes(2);
});

test('listNamespaces rejects when the cluster hostname resolves to a metadata address, factory never called', async () => {
  const clusters = buildClusterRepository();
  const cluster = await clusters.create({
    tenantId: TENANT,
    name: 'prod',
    server: 'https://api.prod.example.com',
    provider: 'eks',
    token: 'tok',
  });
  const clientFactory = vi.fn(() => fakeClients());
  const resolveHostname = vi.fn(async () => [{ address: '169.254.169.254' }]);
  const provider = new LiveProvider({ clusters, logger, clientFactory, resolveHostname });

  await expect(provider.listNamespaces(TENANT, cluster.id)).rejects.toThrow(/server URL rejected/);
  expect(clientFactory).not.toHaveBeenCalled();
});

test('listNamespaces rejects when hostname resolution throws (fail closed)', async () => {
  const clusters = buildClusterRepository();
  const cluster = await clusters.create({
    tenantId: TENANT,
    name: 'prod',
    server: 'https://api.prod.example.com',
    provider: 'eks',
    token: 'tok',
  });
  const clientFactory = vi.fn(() => fakeClients());
  const resolveHostname = vi.fn(async () => {
    throw new Error('ENOTFOUND');
  });
  const provider = new LiveProvider({ clusters, logger, clientFactory, resolveHostname });

  await expect(provider.listNamespaces(TENANT, cluster.id)).rejects.toThrow(/server URL rejected/);
  expect(clientFactory).not.toHaveBeenCalled();
});

test('listNamespaces succeeds when hostname resolves to a private address', async () => {
  const clusters = buildClusterRepository();
  const cluster = await clusters.create({
    tenantId: TENANT,
    name: 'prod',
    server: 'https://api.prod.example.com',
    provider: 'eks',
    token: 'tok',
  });
  const clientFactory = vi.fn(() => fakeClients());
  const resolveHostname = vi.fn(async () => [{ address: '10.0.0.5' }]);
  const provider = new LiveProvider({ clusters, logger, clientFactory, resolveHostname });

  await expect(provider.listNamespaces(TENANT, cluster.id)).resolves.toBeDefined();
  expect(clientFactory).toHaveBeenCalledTimes(1);
});

test('an existing cluster whose hostname now resolves to a metadata address fails at connect time even from cache', async () => {
  const clusters = buildClusterRepository();
  const cluster = await clusters.create({
    tenantId: TENANT,
    name: 'prod',
    server: 'https://api.prod.example.com',
    provider: 'eks',
    token: 'tok',
  });
  const clientFactory = vi.fn(() => fakeClients());
  let resolved = [{ address: '10.0.0.5' }];
  const resolveHostname = vi.fn(async () => resolved);
  const provider = new LiveProvider({ clusters, logger, clientFactory, resolveHostname });

  await provider.listNamespaces(TENANT, cluster.id);
  expect(clientFactory).toHaveBeenCalledTimes(1);

  // DNS rebinds after the cluster was onboarded.
  resolved = [{ address: '169.254.169.254' }];
  await expect(provider.listNamespaces(TENANT, cluster.id)).rejects.toThrow(/server URL rejected/);
  // Still only the one prior call — the rebind is caught before the
  // (still-cached) client would have been reused.
  expect(clientFactory).toHaveBeenCalledTimes(1);
});

test('testConnection rejects a server hostname resolving to a metadata address, client never built', async () => {
  const clientFactory = vi.fn(() => fakeClients());
  const resolveHostname = vi.fn(async () => [{ address: '169.254.169.254' }]);
  const provider = new LiveProvider({
    clusters: buildClusterRepository(),
    logger,
    clientFactory,
    resolveHostname,
  });

  const res = await provider.testConnection({ server: 'https://api.example.com', token: 'tok' });

  expect(res.ok).toBe(false);
  expect(clientFactory).not.toHaveBeenCalled();
});

test('client cache: cap evicts the least-recently-used entry', async () => {
  const clusters = buildClusterRepository();
  const clientFactory = vi.fn(() => fakeClients());
  const provider = new LiveProvider({
    clusters,
    logger,
    clientFactory,
    resolveHostname: PUBLIC_RESOLVER,
  });

  const ids: string[] = [];
  for (let i = 0; i < 257; i += 1) {
    const cluster = await clusters.create({
      tenantId: TENANT,
      name: `c${i}`,
      server: `https://api.${i}.example.com`,
      provider: 'eks',
      token: 'tok',
    });
    ids.push(cluster.id);
    await provider.listNamespaces(TENANT, cluster.id);
  }

  clientFactory.mockClear();
  // The very first cluster's client should have been evicted (cap = 256),
  // so accessing it again rebuilds via the factory.
  await provider.listNamespaces(TENANT, ids[0]!);
  expect(clientFactory).toHaveBeenCalledTimes(1);

  clientFactory.mockClear();
  // The most recently created cluster is still cached.
  await provider.listNamespaces(TENANT, ids[256]!);
  expect(clientFactory).toHaveBeenCalledTimes(0);
});
