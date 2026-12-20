import { describe, expect, it } from 'vitest';
import { covers, topology } from './topology';
import type { GatewayDoc, GatewayStatus } from './types';

const doc: GatewayDoc = {
  listeners: [
    { name: 'web', address: ':80', protocol: 'http' },
    { name: 'tls', address: ':443', protocol: 'https' },
    { name: 'raw', address: ':5432', protocol: 'tcp' },
  ],
  certificates: [{ name: 'c', hosts: ['*.shop.test'] }],
  upstreams: [
    { id: 'app', tenant: 't', targets: [{ address: '10.0.0.1:80' }, { address: '10.0.0.2:80' }] },
    { id: 'db', tenant: 't', targets: [{ address: '10.0.0.9:5432' }] },
    { id: 'old', tenant: 't', targets: [{ address: '10.0.0.5:80' }] },
  ],
  routes: [
    { id: 'redir', tenant: 't', listeners: ['web'], hosts: ['eu.shop.test'], action: { type: 'redirect_https', status: 308 } },
    { id: 'site', tenant: 't', listeners: ['tls'], hosts: ['eu.shop.test', 'shop.test'], action: { type: 'forward', upstream: 'app' } },
    { id: 'api', tenant: 't', listeners: ['tls'], hosts: ['eu.shop.test'], path_prefix: '/api', methods: ['POST'], action: { type: 'forward', upstream: 'app' } },
    { id: 'canary', tenant: 't', listeners: ['tls'], hosts: ['shop.test'], headers: [{ name: 'x-canary', value: 's3cret' }], priority: 5, action: { type: 'forward', upstream: 'app' } },
    { id: 'any', tenant: 't', listeners: ['tls'], hosts: ['*'], action: { type: 'respond', status: 404 } },
  ],
  tcp_routes: [{ id: 'pg', tenant: 't', listeners: ['raw'], upstream: 'db' }],
};
const status = {
  upstreams: [{ id: 'app', targets: [{ address: '10.0.0.1:80', healthy: true, responses: {} }, { address: '10.0.0.2:80', healthy: false, responses: {} }] }],
} as unknown as GatewayStatus;

describe('topology', () => {
  it('matches certificate names like the gateway', () => {
    expect(covers('*.shop.test', 'eu.shop.test')).toBe(true);
    expect(covers('*.shop.test', 'shop.test')).toBe(false);
    expect(covers('*.shop.test', 'a.eu.shop.test')).toBe(false);
  });

  it('groups routes under listeners and hosts with live health', () => {
    const t = topology(doc, status);
    const tls = t.listeners.find((l) => l.name === 'tls')!;
    expect(tls.hosts.map((h) => h.host)).toEqual(['eu.shop.test', 'shop.test', '*']);
    const eu = tls.hosts[0]!;
    expect(eu.noCertificate).toBe(false);
    expect(eu.routes.map((r) => r.id)).toEqual(['api', 'site']);
    expect(tls.hosts[1]!.routes.map((r) => [r.id, r.headers, r.priority])).toEqual([['canary', ['x-canary'], 5], ['site', [], 0]]);
    expect(JSON.stringify(t)).not.toContain('s3cret');
    expect(eu.routes[0]!.upstream).toMatchObject({ id: 'app', healthy: 1, down: 1 });
    expect(eu.routes[0]!.upstream!.targets).toEqual([{ address: '10.0.0.1:80', health: 'healthy' }, { address: '10.0.0.2:80', health: 'unhealthy' }]);
    expect(tls.hosts[1]!.noCertificate).toBe(true);
    expect(tls.hosts[2]!.noCertificate).toBe(false);
    expect(t.listeners[0]!.hosts[0]!.routes[0]).toMatchObject({ action: 'redirect_https', target: '308', upstream: null });
    const raw = t.listeners.find((l) => l.name === 'raw')!;
    expect(raw.tcp).toEqual([{ id: 'pg', sni: 'catch-all', upstream: { id: 'db', targets: [{ address: '10.0.0.9:5432', health: null }], healthy: 0, down: 0 } }]);
    expect(t.unused.map((u) => u.id)).toEqual(['old']);
  });

  it('never counts a target without a health check as healthy', () => {
    const unchecked = {
      upstreams: [{ id: 'app', targets: [{ address: '10.0.0.1:80', healthy: true, health: 'unchecked', responses: {} }, { address: '10.0.0.2:80', healthy: true, health: 'healthy', responses: {} }] }],
    } as unknown as GatewayStatus;
    const up = topology(doc, unchecked).listeners.find((l) => l.name === 'tls')!.hosts[0]!.routes[0]!.upstream!;
    expect(up).toMatchObject({ healthy: 1, down: 0 });
    expect(up.targets.map((x) => x.health)).toEqual(['unchecked', 'healthy']);
  });

  it('works without live status', () => {
    const t = topology(doc, null);
    expect(t.listeners[1]!.hosts[0]!.routes[0]!.upstream!.targets.every((x) => x.health === null)).toBe(true);
  });
});
