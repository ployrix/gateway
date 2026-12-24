import { describe, expect, it } from 'vitest';
import { LIMIT_DEFAULTS, cacheToForm, clusterToForm, fieldToBytes, formToCache, formToCluster, formToGeoIp, formToLimits, geoipToForm, limitsToForm, msToSeconds, routesUsingCache, routesUsingCountries,
  usingAsns, secondsToMs, sizeToField, validateCache, validateCluster, validateGeoIp, validateLimits } from './settings';

describe('sizes', () => {
  it('picks the largest exact unit', () => {
    expect(sizeToField(100 * 1024 ** 2, 'MiB')).toEqual({ value: '100', unit: 'MiB' });
    expect(sizeToField(1024 ** 3, 'MiB')).toEqual({ value: '1', unit: 'GiB' });
    expect(sizeToField(1500, 'MiB')).toEqual({ value: '1500', unit: 'B' });
    expect(sizeToField(0, 'MiB')).toEqual({ value: '0', unit: 'MiB' });
    expect(sizeToField(undefined, 'GiB')).toEqual({ value: '', unit: 'GiB' });
  });
  it('converts back, refusing fractions of a byte', () => {
    expect(fieldToBytes({ value: '2', unit: 'KiB' })).toBe(2048);
    expect(fieldToBytes({ value: '0.5', unit: 'MiB' })).toBe(524288);
    expect(fieldToBytes({ value: '', unit: 'MiB' })).toBeUndefined();
    expect(fieldToBytes({ value: '1.5', unit: 'B' })).toBeNaN();
    expect(fieldToBytes({ value: 'abc', unit: 'MiB' })).toBeNaN();
    expect(fieldToBytes({ value: '-1', unit: 'MiB' })).toBeNaN();
  });
  it('converts durations between milliseconds and seconds', () => {
    expect(msToSeconds(10_000)).toBe('10');
    expect(msToSeconds(250)).toBe('0.25');
    expect(msToSeconds(undefined)).toBe('');
    expect(secondsToMs('0.25')).toBe(250);
    expect(secondsToMs('30')).toBe(30_000);
    expect(secondsToMs('')).toBeUndefined();
    expect(secondsToMs('0.0001')).toBeNaN();
    expect(secondsToMs('x')).toBeNaN();
  });
});

describe('limits', () => {
  it('accepts the default body size and refuses more than 1 TiB', () => {
    const f = limitsToForm({});
    f.max_request_body_bytes = { value: '100', unit: 'MiB' };
    expect(validateLimits(f).max_request_body_bytes).toBeUndefined();
    f.max_request_body_bytes = { value: '1', unit: 'TiB' };
    expect(validateLimits(f).max_request_body_bytes).toBeUndefined();
    f.max_request_body_bytes = { value: '1025', unit: 'GiB' };
    expect(validateLimits(f).max_request_body_bytes).toBeDefined();
  });
  const stored = { max_connections_per_listener: 500, max_request_body_bytes: 10 * 1024 ** 2, request_header_timeout_ms: 5000, future_field: 1 };
  it('reads the document in display units', () => {
    const f = limitsToForm(stored);
    expect(f.max_connections_per_listener).toBe('500');
    expect(f.max_request_body_bytes).toEqual({ value: '10', unit: 'MiB' });
    expect(f.request_header_timeout_ms).toBe('5');
    expect(f.max_request_headers).toBe('');
  });
  it('writes only what is set and keeps unknown fields', () => {
    const f = { ...limitsToForm(stored), max_request_headers: '50', request_header_timeout_ms: '2.5' };
    expect(formToLimits(stored, f)).toEqual({ ...stored, max_request_headers: 50, request_header_timeout_ms: 2500 });
  });
  it('does not write defaults the document did not have', () => {
    const f = { ...limitsToForm(null), max_connections_per_listener: '10000', max_request_headers: '100', request_header_timeout_ms: '10' };
    expect(formToLimits(null, f)).toBeUndefined();
    expect(formToLimits({ max_request_headers: 100 }, { ...limitsToForm({ max_request_headers: 100 }) })).toEqual({ max_request_headers: 100 });
  });
  it('removes a field that was emptied', () => {
    expect(formToLimits(stored, { ...limitsToForm(stored), max_connections_per_listener: '' })).not.toHaveProperty('max_connections_per_listener');
  });
  it('accepts the defaults and the boundaries', () => {
    expect(validateLimits(limitsToForm(null))).toEqual({});
    const f = { ...limitsToForm(null), max_request_headers: '8', request_header_timeout_ms: '0.1', request_body_timeout_ms: '86400', max_connections_per_client: '0' };
    expect(validateLimits(f)).toEqual({});
  });
  it('rejects values the gateway rejects', () => {
    const f = { ...limitsToForm(null), max_connections_per_listener: '0', max_request_headers: '7', tls_handshake_timeout_ms: '0.05', request_body_timeout_ms: '0.5', min_request_body_rate: '1.5', max_requests_per_client: '1000001' };
    expect(Object.keys(validateLimits(f)).sort()).toEqual(['max_connections_per_listener', 'max_request_headers', 'max_requests_per_client', 'min_request_body_rate', 'request_body_timeout_ms', 'tls_handshake_timeout_ms']);
    expect(validateLimits({ ...limitsToForm(null), max_request_body_bytes: { value: '2', unit: 'TiB' } })).toHaveProperty('max_request_body_bytes');
    expect(validateLimits({ ...limitsToForm(null), max_request_body_bytes: { value: '0', unit: 'MiB' } })).toEqual({});
  });
  it('treats 256 connections per client as the default and keeps an explicit 0', () => {
    expect(LIMIT_DEFAULTS.max_connections_per_client).toBe(256);
    expect(formToLimits(null, { ...limitsToForm(null), max_connections_per_client: '256' })).toBeUndefined();
    expect(formToLimits(null, { ...limitsToForm(null), max_connections_per_client: '0' })).toEqual({ max_connections_per_client: 0 });
  });
  it('accepts 0 or a range for the connection timeouts', () => {
    for (const k of ['idle_connection_timeout_ms', 'client_write_timeout_ms'] as const) {
      for (const v of ['0', '0.1', '75', '86400']) expect(validateLimits({ ...limitsToForm(null), [k]: v })).toEqual({});
      for (const v of ['0.05', '86401', 'x']) expect(validateLimits({ ...limitsToForm(null), [k]: v })).toHaveProperty(k);
    }
    expect(formToLimits(null, { ...limitsToForm(null), client_write_timeout_ms: '60' })).toBeUndefined();
    expect(formToLimits(null, { ...limitsToForm(null), idle_connection_timeout_ms: '0' })).toEqual({ idle_connection_timeout_ms: 0 });
    expect(formToLimits(null, { ...limitsToForm(null), idle_connection_timeout_ms: '75' })).toBeUndefined();
  });
});

describe('cache', () => {
  const stored = { memory_bytes: 128 * 1024 ** 2, disk: { path: '/var/cache/gw', max_bytes: 2 * 1024 ** 3 }, extra: true };
  it('reads and writes back unchanged', () => {
    const f = cacheToForm(stored);
    expect(f).toMatchObject({ enabled: true, memory: { value: '128', unit: 'MiB' }, disk_enabled: true, disk_path: '/var/cache/gw', disk_max: { value: '2', unit: 'GiB' } });
    expect(formToCache(stored, f)).toEqual(stored);
  });
  it('is off without the section, and removes it when turned off', () => {
    expect(cacheToForm(null).enabled).toBe(false);
    expect(formToCache(stored, { ...cacheToForm(stored), enabled: false })).toBeUndefined();
  });
  it('turns on with defaults written as nothing', () => {
    expect(formToCache(null, { ...cacheToForm(null), enabled: true })).toEqual({});
  });
  it('drops the disk tier when it is turned off', () => {
    expect(formToCache(stored, { ...cacheToForm(stored), disk_enabled: false })).toEqual({ memory_bytes: 128 * 1024 ** 2, extra: true });
  });
  it('checks memory, object size and disk like the gateway', () => {
    const on = { ...cacheToForm(null), enabled: true };
    const ctx = { routesUsingCache: [] };
    expect(validateCache(on, ctx)).toEqual({});
    expect(validateCache({ ...on, memory: { value: '512', unit: 'KiB' } }, ctx)).toHaveProperty('memory');
    expect(validateCache({ ...on, max_object: { value: '17', unit: 'MiB' } }, ctx)).toHaveProperty('max_object');
    expect(validateCache({ ...on, max_object: { value: '16', unit: 'MiB' } }, ctx)).toEqual({});
    expect(validateCache({ ...on, max_object: { value: '0', unit: 'B' } }, ctx)).toHaveProperty('max_object');
    expect(validateCache({ ...on, disk_enabled: true, disk_path: 'relative' }, ctx)).toHaveProperty('disk_path');
    expect(validateCache({ ...on, disk_enabled: true, disk_path: '/c', disk_max: { value: '8', unit: 'MiB' } }, ctx)).toHaveProperty('disk_max');
    expect(validateCache({ ...on, disk_enabled: true, disk_path: '/c', disk_max: { value: '16', unit: 'MiB' } }, ctx)).toEqual({});
  });
  it('refuses to turn the cache off while routes use it', () => {
    const routes = [{ id: 'a', middlewares: { cache: { ttl_seconds: 5 } } }, { id: 'b', middlewares: { compress: true } }, { id: 'c' }];
    expect(routesUsingCache(routes)).toEqual(['a']);
    expect(validateCache({ ...cacheToForm(null), enabled: false }, { routesUsingCache: ['a'] })).toHaveProperty('enabled');
  });
});

describe('cluster', () => {
  it('reads and writes the peers', () => {
    const f = clusterToForm({ challenge_peers: ['10.0.0.2:80', '[::1]:8080'] });
    expect(f.peers).toBe('10.0.0.2:80\n[::1]:8080');
    expect(formToCluster({ challenge_peers: [] }, { peers: ' 10.0.0.3:80 , 10.0.0.4:80\n' })).toEqual({ challenge_peers: ['10.0.0.3:80', '10.0.0.4:80'] });
  });
  it('removes the section when there are no peers', () => {
    expect(formToCluster({ challenge_peers: ['10.0.0.2:80'] }, { peers: '' })).toBeUndefined();
  });
  it('accepts unicast peers only', () => {
    expect(validateCluster({ peers: '10.0.0.2:80\n[2001:db8::1]:80' })).toEqual({});
    expect(validateCluster({ peers: '0.0.0.0:80' })).toHaveProperty('peers');
    expect(validateCluster({ peers: '[::]:80' })).toHaveProperty('peers');
    expect(validateCluster({ peers: '224.0.0.1:80' })).toHaveProperty('peers');
    expect(validateCluster({ peers: '[ff02::1]:80' })).toHaveProperty('peers');
    expect(validateCluster({ peers: 'node.example.com:80' })).toHaveProperty('peers');
    expect(validateCluster({ peers: '10.0.0.2' })).toHaveProperty('peers');
    expect(validateCluster({ peers: '10.0.0.2:0' })).toHaveProperty('peers');
    expect(validateCluster({ peers: '10.0.0.2:80\n10.0.0.2:80' })).toHaveProperty('peers');
    expect(validateCluster({ peers: Array.from({ length: 17 }, (_, i) => `10.0.0.${i + 1}:80`).join('\n') })).toHaveProperty('peers');
  });
});

describe('country and network databases', () => {
  const form = (database: string, asn_database = '') => ({ database, asn_database });
  const none = { countries: [], asns: [] };
  it('reads and writes the paths, keeping other fields', () => {
    expect(geoipToForm(null)).toEqual(form(''));
    expect(geoipToForm({ database: '/data/c.mmdb', asn_database: '/data/a.mmdb' })).toEqual(form('/data/c.mmdb', '/data/a.mmdb'));
    expect(formToGeoIp(null, form(' /data/c.mmdb '))).toEqual({ database: '/data/c.mmdb' });
    expect(formToGeoIp({ database: '/a', future: 1 }, form('', '/b'))).toEqual({ asn_database: '/b', future: 1 });
    expect(formToGeoIp({ database: '/a' }, form(''))).toBeUndefined();
  });
  it('wants absolute paths, and a database while something filters by it', () => {
    expect(validateGeoIp(form('/data/c.mmdb', '/data/a.mmdb'), none)).toEqual({});
    expect(validateGeoIp(form(''), none)).toEqual({});
    expect(validateGeoIp(form('c.mmdb', 'a.mmdb'), none)).toEqual({ database: expect.any(String), asn_database: expect.any(String) });
    expect(validateGeoIp(form('/' + 'a'.repeat(1030)), none)).toHaveProperty('database');
    expect(validateGeoIp(form(''), { countries: ['r1'], asns: [] }).database).toMatch(/r1/);
    expect(validateGeoIp(form('/c'), { countries: ['r1'], asns: ['r2'] })).toEqual({ asn_database: expect.stringMatching(/r2/) });
  });
  it('finds what filters by country and by network', () => {
    const routes = [{ id: 'a', middlewares: { countries: { deny: ['IN'] } } }, { id: 'b', middlewares: { asn: { deny: [7] } } }, { id: 'c' }];
    expect(routesUsingCountries(routes)).toEqual(['a']);
    expect(usingAsns({ routes })).toEqual(['b']);
    expect(usingAsns({ routes, blocklist: { asns: [7] } })).toEqual(['b', 'Blocked visitors']);
    expect(usingAsns({ blocklist: { asns: [] } })).toEqual([]);
  });
});

describe('protection limits', () => {
  it('reads and writes the profile, totals and memory shedding', () => {
    const stored = { protection: 'standard', max_connections: 1000, memory_shedding: { high_percent: 85, interval_ms: 500 } };
    const f = limitsToForm(stored);
    expect([f.protection, f.max_connections, f.max_in_flight_per_tenant, f.memory, f.memory_high_percent]).toEqual(['standard', '1000', '', 'on', '85']);
    // Unknown memory fields (interval) stay; emptied fields go.
    expect(formToLimits(stored, { ...f, max_in_flight_per_tenant: '64', memory_low_percent: '70' })).toEqual({
      ...stored,
      max_in_flight_per_tenant: 64,
      memory_shedding: { high_percent: 85, low_percent: 70, interval_ms: 500 },
    });
    expect(formToLimits(stored, { ...f, memory: 'off' })?.memory_shedding).toEqual({ high_percent: 85, interval_ms: 500, enabled: false });
    expect(formToLimits(stored, { ...f, memory: 'profile', protection: '' })).toEqual({ max_connections: 1000 });
    // Requests per client: empty leaves it to the profile, 0 is written (off even under a profile).
    expect(formToLimits(stored, f)).not.toHaveProperty('max_requests_per_client');
    expect(formToLimits(stored, { ...f, max_requests_per_client: '0' })?.max_requests_per_client).toBe(0);
    expect(limitsToForm({ max_requests_per_client: 0 }).max_requests_per_client).toBe('0');
    expect(limitsToForm({ memory_shedding: { enabled: false } }).memory).toBe('off');
  });
  it('does not write a profile of "off" the document did not have', () => {
    expect(formToLimits(null, { ...limitsToForm(null), protection: 'off' })).toBeUndefined();
    expect(formToLimits({ protection: 'off' }, limitsToForm({ protection: 'off' }))).toEqual({ protection: 'off' });
  });
  it('checks the ranges and that the low mark is below the high one', () => {
    const f = { ...limitsToForm(null), max_connections: '10000001', max_in_flight_per_tenant: 'x', memory: 'on' as const, memory_high_percent: '80', memory_low_percent: '80' };
    const e = validateLimits(f);
    expect(e.max_connections).toBeDefined();
    expect(e.max_in_flight_per_tenant).toBeDefined();
    expect(e.memory_low_percent).toBe('Must be below the high mark.');
    expect(validateLimits({ ...f, memory_high_percent: '100' }).memory_high_percent).toBeDefined();
    // Memory fields are not checked unless shedding is chosen.
    expect(validateLimits({ ...limitsToForm(null), memory_high_percent: '999' }).memory_high_percent).toBeUndefined();
  });
});
