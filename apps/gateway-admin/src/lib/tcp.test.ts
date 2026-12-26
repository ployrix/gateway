import { describe, expect, it } from 'vitest';
import { endsTls, formToTcpRoute, sniSummary, tcpRouteToForm, unixTargets, validateTcpRoute, type TcpContext } from './tcp';

const route = { id: 'db', tenant: 't', listeners: ['pg'], sni: ['db.example.com'], upstream: 'pg-up', send_proxy_protocol: 'v2', idle_timeout_seconds: 600, future: 1 };
const ctx: TcpContext = {
  others: [],
  listeners: new Map([['pg', 'tcp'], ['web', 'http']]),
  upstreams: [{ id: 'pg-up', tenant: 't', targets: [{ address: '10.0.0.1:5432' }] }, { id: 'sock', tenant: 't', targets: [{ address: 'unix:/run/x.sock' }] }, { id: 'secure', tenant: 't', targets: [{ address: 'https://db.internal:5432' }] }, { id: 'foreign', tenant: 'other', targets: [{ address: '10.0.0.2:1' }] }],
};
const form = (over = {}) => ({ ...tcpRouteToForm(route, { tenant: '', listeners: [] }), ...over });

describe('tcp route form', () => {
  it('starts blank with the defaults given', () => {
    expect(tcpRouteToForm(null, { tenant: 'acme', listeners: ['pg'] })).toEqual({ id: '', tenant: 'acme', listeners: ['pg'], sni: [], upstream: '', proxy: '', idle: '', tls: false, alpn: '' });
  });
  it('reads an item', () => {
    expect(form()).toMatchObject({ id: 'db', sni: ['db.example.com'], proxy: 'v2', idle: '600' });
  });
  it('keeps unknown fields when saving', () => {
    expect(formToTcpRoute(route, form({ upstream: 'other' }))).toEqual({ ...route, upstream: 'other' });
  });
  it('writes nothing for empty optional fields', () => {
    const f = { ...tcpRouteToForm(null, { tenant: 't', listeners: ['pg'] }), id: 'x', upstream: 'u' };
    expect(formToTcpRoute(null, f)).toEqual({ id: 'x', tenant: 't', listeners: ['pg'], upstream: 'u' });
    expect(formToTcpRoute(route, { ...form(), sni: [], proxy: '', idle: '' })).toEqual({ id: 'db', tenant: 't', listeners: ['pg'], upstream: 'pg-up', future: 1 });
  });
  it('does not write the default idle timeout unless the document had it', () => {
    expect(formToTcpRoute(null, { ...form(), idle: '3600' })).not.toHaveProperty('idle_timeout_seconds');
    expect(formToTcpRoute({ ...route, idle_timeout_seconds: 3600 }, { ...form(), idle: '3600' })).toHaveProperty('idle_timeout_seconds', 3600);
  });
  it('ends TLS here, keeping what the form does not show', () => {
    const ends = { ...route, tls: { alpn: ['postgresql', 'h2'], future: 1 } };
    const f = tcpRouteToForm(ends, { tenant: '', listeners: [] });
    expect(f).toMatchObject({ tls: true, alpn: 'postgresql, h2' });
    expect(formToTcpRoute(ends, f)).toEqual(ends);
    expect(formToTcpRoute(ends, { ...f, alpn: '' }).tls).toEqual({ future: 1 });
    expect(formToTcpRoute(ends, { ...f, tls: false })).toEqual(route);
    expect(formToTcpRoute(null, { ...form(), tls: true }).tls).toEqual({});
    expect([endsTls(ends), endsTls(route)]).toEqual([true, false]);
  });
  it('summarises server names', () => {
    expect(sniSummary(route)).toBe('db.example.com');
    expect(sniSummary({ id: 'x' })).toBe('any (catch-all)');
  });
  it('finds unix targets', () => {
    expect(unixTargets(ctx.upstreams[1])).toEqual(['unix:/run/x.sock']);
    expect(unixTargets(ctx.upstreams[0])).toEqual([]);
    expect(unixTargets(undefined)).toEqual([]);
  });
});

describe('tcp route validation', () => {
  it('accepts a good route', () => {
    expect(validateTcpRoute(form(), ctx)).toEqual({});
  });
  it('checks the id and tenant', () => {
    expect(validateTcpRoute(form({ id: '' }), ctx)).toHaveProperty('id');
    expect(validateTcpRoute(form({ id: 'Bad Id' }), ctx)).toHaveProperty('id');
    expect(validateTcpRoute(form(), { ...ctx, others: [{ id: 'db', listeners: ['pg'], sni: ['x.com'] }] })).toHaveProperty('id');
    expect(validateTcpRoute(form({ tenant: ' ' }), ctx)).toHaveProperty('tenant');
  });
  it('wants TCP listeners that exist', () => {
    expect(validateTcpRoute(form({ listeners: [] }), ctx)).toHaveProperty('listeners');
    expect(validateTcpRoute(form({ listeners: ['web'] }), ctx).listeners).toMatch(/not a TCP/);
    expect(validateTcpRoute(form({ listeners: ['nope'] }), ctx).listeners).toMatch(/no listener/);
  });
  it('checks server names', () => {
    expect(validateTcpRoute(form({ sni: ['*.example.com', '10.0.0.1'] }), ctx)).toEqual({});
    expect(validateTcpRoute(form({ sni: ['Example.com'] }), ctx)).toHaveProperty('sni');
    expect(validateTcpRoute(form({ sni: ['*'] }), ctx)).toHaveProperty('sni');
    expect(validateTcpRoute(form({ sni: ['*.com'] }), ctx)).toHaveProperty('sni');
    expect(validateTcpRoute(form({ sni: ['a.com', 'a.com'] }), ctx)).toHaveProperty('sni');
  });
  it('allows one catch-all and one route per name on a listener', () => {
    const other = { id: 'o', listeners: ['pg'], sni: ['db.example.com'] };
    expect(validateTcpRoute(form(), { ...ctx, others: [other] }).sni).toMatch(/db\.example\.com/);
    const catchAll = { id: 'c', listeners: ['pg'] };
    expect(validateTcpRoute(form({ sni: [] }), { ...ctx, others: [catchAll] }).sni).toMatch(/catch-all/);
    expect(validateTcpRoute(form(), { ...ctx, others: [catchAll] })).toEqual({});
    expect(validateTcpRoute(form(), { ...ctx, others: [{ id: 'o', listeners: ['elsewhere'], sni: ['db.example.com'] }] })).toEqual({});
  });
  it('checks the upstream', () => {
    expect(validateTcpRoute(form({ upstream: '' }), ctx)).toHaveProperty('upstream');
    expect(validateTcpRoute(form({ upstream: 'zz' }), ctx).upstream).toMatch(/no upstream/);
    expect(validateTcpRoute(form({ upstream: 'foreign' }), ctx).upstream).toMatch(/another tenant/);
    expect(validateTcpRoute(form({ upstream: 'sock' }), ctx).upstream).toMatch(/unix socket/);
  });
  it('takes https targets only where TLS ends here', () => {
    expect(validateTcpRoute(form({ upstream: 'secure' }), ctx).upstream).toMatch(/https/);
    expect(validateTcpRoute(form({ upstream: 'secure', tls: true }), ctx)).toEqual({});
    expect(validateTcpRoute(form({ upstream: 'sock', tls: true }), ctx).upstream).toMatch(/unix socket/);
  });
  it('checks the protocol names', () => {
    expect(validateTcpRoute(form({ tls: true, alpn: 'postgresql, h2' }), ctx)).toEqual({});
    expect(validateTcpRoute(form({ tls: true, alpn: 'é' }), ctx)).toHaveProperty('alpn');
    expect(validateTcpRoute(form({ tls: true, alpn: 'x'.repeat(256) }), ctx)).toHaveProperty('alpn');
    expect(validateTcpRoute(form({ tls: true, alpn: Array.from({ length: 17 }, (_, i) => `p${i}`).join(' ') }), ctx).alpn).toMatch(/16/);
    expect(validateTcpRoute(form({ tls: false, alpn: 'é' }), ctx)).toEqual({});
  });
  it('checks the idle timeout', () => {
    expect(validateTcpRoute(form({ idle: '' }), ctx)).toEqual({});
    expect(validateTcpRoute(form({ idle: '86400' }), ctx)).toEqual({});
    for (const idle of ['0', '86401', '1.5', 'x']) expect(validateTcpRoute(form({ idle }), ctx)).toHaveProperty('idle');
  });
});
