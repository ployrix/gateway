import { describe, expect, it } from 'vitest';
import { attention, beforeFirstSite, certificateNote, certificateTotal, targetCounts } from './overview';
import type { GatewayDoc, GatewayStatus } from './types';

const t = (address: string, health: 'healthy' | 'unhealthy' | 'failing' | 'unchecked') => ({ address, healthy: health !== 'unhealthy', health, responses: {} });
const status = (over: Partial<GatewayStatus> = {}): GatewayStatus => ({
  generation: 1, revision: 'r1', applied_at_unix: 0, last_rejected: null, listeners: [{ name: 'web', address: '0.0.0.0:80' }], routes: 2, certificates: 0, open_connections: 0,
  upstreams: [{ id: 'api', targets: [t('a:1', 'healthy'), t('a:2', 'unhealthy')] }, { id: 'web', targets: [t('w:1', 'unchecked')] }],
  ...over,
});

describe('targetCounts', () => {
  it('keeps unchecked targets apart from healthy and unhealthy ones', () => {
    expect(targetCounts(status())).toEqual({ healthy: 1, unhealthy: 1, failing: 0, unchecked: 1 });
  });
});

describe('attention', () => {
  it('lists down targets with their upstream and a link to the filtered table; unchecked is not a problem', () => {
    expect(attention(status())).toEqual([{ tone: 'bad', text: '1 target unhealthy in api', href: '#/overview?health=unhealthy' }]);
    expect(attention(status({ upstreams: [{ id: 'web', targets: [t('w:1', 'unchecked')] }] }))).toEqual([]);
  });
  it('reports a refused configuration, empty upstreams and certificates close to expiry', () => {
    const now = 1_000_000;
    const items = attention(status({
      upstreams: [{ id: 'empty', targets: [] }],
      last_rejected: { at_unix: 1, revision: null, errors: [] },
      acme: [{ name: 'site', hosts: ['a.test'], state: 'valid', not_after_unix: now + 3 * 86400 }, { name: 'bad', hosts: ['b.test'], state: 'failing' }],
    }), now);
    expect(items.map((i) => i.text)).toEqual([
      '1 upstream without targets: empty',
      'The last configuration sent was refused; the previous one keeps running',
      'Certificate site expires in 3 days',
      'Certificate bad cannot be issued',
    ]);
  });
});

describe('certificateNote', () => {
  it('explains zero certificates only from the document', () => {
    expect(certificateNote(status(), null)).toBeNull();
    expect(certificateNote(status(), { listeners: [{ name: 'web', address: ':80', protocol: 'http' }] })?.text).toBe('None needed yet: no listener serves HTTPS.');
    expect(certificateNote(status(), { listeners: [{ name: 'tls', address: ':443', protocol: 'https' }] })).toEqual({ tone: 'warn', text: '1 HTTPS listener but no certificate is loaded.' });
    expect(certificateNote(status({ acme: [{ name: 's', hosts: [], state: 'pending' }] }), { listeners: [{ name: 'tls', address: ':443', protocol: 'https' }] })?.text).toBe('1 certificate being requested from the ACME authority.');
    expect(certificateNote(status({ certificates: 2 }), { listeners: [] })).toBeNull();
  });
});

describe('managed certificates count', () => {
  it('issued ACME certificates are loaded certificates', () => {
    const st = status({ acme: [{ name: 'a', hosts: ['a.example'], state: 'valid' }, { name: 'b', hosts: ['b.example'], state: 'pending' }] });
    expect(certificateNote(st, { listeners: [{ name: 'tls', address: ':443', protocol: 'https' }] })).toBeNull();
    expect(certificateTotal(st)).toEqual({ total: 1, files: 0, managed: 1 });
    expect(certificateTotal(status({ certificates: 2 }))).toEqual({ total: 2, files: 2, managed: 0 });
  });
});

describe('beforeFirstSite', () => {
  const http = (id: string, tenant: string) => ({ id, tenant, listeners: ['web'], hosts: [`${id}.example`], action: { type: 'forward', upstream: id } });
  const doc: GatewayDoc = { routes: [http('panel', 'system')], tcp_routes: [], udp_routes: [] };
  const database = { id: 'db', tenant: 't', listeners: ['db'], upstream: 'db' };

  it('tells a gateway without routes from one that serves only its panel', () => {
    expect(beforeFirstSite(status({ routes: 0 }), { routes: [] })).toBe('nothing');
    expect(beforeFirstSite(status({ routes: 1 }), doc)).toBe('panel');
    expect(beforeFirstSite(status({ routes: 2 }), { ...doc, routes: [http('panel', 'system'), http('shop', 't')] })).toBeNull();
  });

  it('goes by the number of routes alone while the document is not known', () => {
    expect(beforeFirstSite(status({ routes: 0 }), null)).toBe('nothing');
    expect(beforeFirstSite(status({ routes: 1 }), null)).toBeNull();
  });

  it('counts a database or another service without HTTP as something that is served', () => {
    expect(beforeFirstSite(status({ routes: 1 }), { ...doc, tcp_routes: [database] })).toBeNull();
    expect(beforeFirstSite(status({ routes: 1 }), { ...doc, udp_routes: [database] })).toBeNull();
    expect(beforeFirstSite(status({ routes: 0 }), { routes: [], tcp_routes: [database] })).toBeNull();
  });
});
