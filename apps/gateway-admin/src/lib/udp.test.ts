import { describe, expect, it } from 'vitest';
import type { TcpContext } from './tcp';
import { formToUdpRoute, udpRouteToForm, validateUdpRoute } from './udp';

const route = { id: 'dns', tenant: 't', listeners: ['dns'], upstream: 'ns', idle_timeout_seconds: 10, future: 1 };
const ctx: TcpContext = {
  others: [],
  listeners: new Map([['dns', 'udp'], ['game', 'udp'], ['pg', 'tcp']]),
  upstreams: [
    { id: 'ns', tenant: 't', targets: [{ address: '10.0.0.1:53' }] },
    { id: 'sock', tenant: 't', targets: [{ address: 'unix:/run/x.sock' }] },
    { id: 'secure', tenant: 't', targets: [{ address: 'https://app.test' }] },
    { id: 'foreign', tenant: 'other', targets: [{ address: '10.0.0.2:1' }] },
  ],
};
const form = (over = {}) => ({ ...udpRouteToForm(route, { tenant: '', listeners: [] }), ...over });

describe('udp route form', () => {
  it('starts blank with the defaults given and reads an item', () => {
    expect(udpRouteToForm(null, { tenant: 'acme', listeners: ['dns'] })).toEqual({ id: '', tenant: 'acme', listeners: ['dns'], upstream: '', idle: '' });
    expect(form()).toEqual({ id: 'dns', tenant: 't', listeners: ['dns'], upstream: 'ns', idle: '10' });
  });
  it('keeps unknown fields and writes no default', () => {
    expect(formToUdpRoute(route, form({ upstream: 'other' }))).toEqual({ ...route, upstream: 'other' });
    expect(formToUdpRoute(null, form({ idle: '' }))).toEqual({ id: 'dns', tenant: 't', listeners: ['dns'], upstream: 'ns' });
    expect(formToUdpRoute(null, form({ idle: '60' }))).not.toHaveProperty('idle_timeout_seconds');
    expect(formToUdpRoute(route, form({ idle: '60' }))).toHaveProperty('idle_timeout_seconds', 60);
  });
});

describe('udp route validation', () => {
  it('accepts a good route', () => {
    expect(validateUdpRoute(form(), ctx)).toEqual({});
    expect(validateUdpRoute(form({ idle: '' }), { ...ctx, others: [{ id: 'o', listeners: ['game'] }] })).toEqual({});
  });
  it('checks the id and tenant', () => {
    expect(validateUdpRoute(form({ id: '' }), ctx)).toHaveProperty('id');
    expect(validateUdpRoute(form(), { ...ctx, others: [{ id: 'dns', listeners: ['game'] }] })).toHaveProperty('id');
    expect(validateUdpRoute(form({ tenant: ' ' }), ctx)).toHaveProperty('tenant');
  });
  it('wants UDP listeners without another route', () => {
    expect(validateUdpRoute(form({ listeners: [] }), ctx)).toHaveProperty('listeners');
    expect(validateUdpRoute(form({ listeners: ['pg'] }), ctx).listeners).toMatch(/not a UDP/);
    expect(validateUdpRoute(form({ listeners: ['nope'] }), ctx).listeners).toMatch(/no listener/);
    expect(validateUdpRoute(form(), { ...ctx, others: [{ id: 'o', listeners: ['dns'] }] }).listeners).toMatch(/already has a route \(o\)/);
  });
  it('checks the upstream and the idle time', () => {
    for (const [upstream, why] of [['', /Pick/], ['zz', /no upstream/], ['foreign', /another tenant/], ['sock', /unix socket/], ['secure', /https/]] as const) {
      expect(validateUdpRoute(form({ upstream }), ctx).upstream).toMatch(why);
    }
    for (const idle of ['0', '86401', '1.5', 'x']) expect(validateUdpRoute(form({ idle }), ctx)).toHaveProperty('idle');
  });
});
