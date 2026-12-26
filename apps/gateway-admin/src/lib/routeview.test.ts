import { describe, expect, it } from 'vitest';
import { hostCovered, routeHealth, routeTls } from './routeview';
import type { GatewayStatus } from './types';

const doc = {
  listeners: [{ name: 'web', protocol: 'http' }, { name: 'tls', protocol: 'https' }],
  certificates: [{ name: 'a', hosts: ['a.example.com'] }],
  acme: { certificates: [{ name: 'w', hosts: ['*.apps.example.com'] }] },
};
const status = (targets: { healthy: boolean; health?: 'healthy' | 'unhealthy' | 'failing' | 'unchecked' }[]): GatewayStatus =>
  ({ generation: 1, revision: null, applied_at_unix: null, last_rejected: null, listeners: [], routes: 1, certificates: 0, open_connections: 0, upstreams: [{ id: 'api', targets: targets.map((t, i) => ({ address: `10.0.0.${i}:80`, responses: {}, ...t })) }] }) as GatewayStatus;

describe('hostCovered', () => {
  it('matches exact names and one wildcard label', () => {
    expect(hostCovered('a.example.com', 'A.example.com')).toBe(true);
    expect(hostCovered('*.example.com', 'x.example.com')).toBe(true);
    expect(hostCovered('*.example.com', 'x.y.example.com')).toBe(false);
    expect(hostCovered('*.example.com', 'example.com')).toBe(false);
  });
});

describe('routeTls', () => {
  it('reads listeners, redirects and certificates', () => {
    expect(routeTls({ listeners: ['web'], hosts: ['a.example.com'] }, doc).text).toBe('HTTP only');
    expect(routeTls({ listeners: ['web'], action: { type: 'redirect_https' } }, doc).text).toBe('Redirects to HTTPS');
    expect(routeTls({ listeners: ['tls'], hosts: ['a.example.com'] }, doc).tone).toBe('ok');
    expect(routeTls({ listeners: ['tls'], hosts: ['x.apps.example.com'] }, doc).tone).toBe('ok');
    const missing = routeTls({ listeners: ['tls'], hosts: ['b.example.com'] }, doc);
    expect(missing).toMatchObject({ tone: 'warn', text: 'No certificate' });
    expect(missing.title).toContain('b.example.com');
    // No listeners of its own: on every listener, so HTTPS counts.
    expect(routeTls({ hosts: ['a.example.com'] }, doc).tone).toBe('ok');
  });
});

describe('routeHealth', () => {
  const fwd = { action: { type: 'forward', upstream: 'api' } };
  it('summarises the upstream of a forwarding route', () => {
    expect(routeHealth({ action: { type: 'respond' } }, status([]))).toBeNull();
    expect(routeHealth({ ...fwd, middlewares: { redirect: { to: 'https://a.test' } } }, status([]))).toBeNull();
    // A redirect for some paths only: the upstream answers the others.
    expect(routeHealth({ ...fwd, middlewares: { redirect: { to: 'https://{host}', path: { type: 'replace_regex', regex: '^/old/', with: '/new/' } } } }, status([]))).toMatchObject({ tone: 'bad', text: 'No targets' });
    expect(routeHealth(fwd, null)).toBeNull();
    expect(routeHealth(fwd, status([]))).toMatchObject({ tone: 'bad', text: 'No targets' });
    expect(routeHealth(fwd, status([{ healthy: true, health: 'healthy' }, { healthy: false, health: 'unhealthy' }]))).toMatchObject({ tone: 'warn', text: '1/2 down' });
    expect(routeHealth(fwd, status([{ healthy: true, health: 'healthy' }]))).toMatchObject({ tone: 'ok', text: '1/1 healthy' });
    expect(routeHealth(fwd, status([{ healthy: true, health: 'unchecked' }]))).toMatchObject({ tone: 'neutral', text: 'Unchecked' });
    expect(routeHealth({ action: { type: 'forward', upstream: 'new' } }, status([]))).toMatchObject({ text: 'Not running' });
  });
});
