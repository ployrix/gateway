import { describe, expect, it } from 'vitest';
import { attributionLink, configChanged, lastError, outcomeMessage, pathField, statusLines, type GeoipStatus } from './geoip';

const status = (o: Partial<GeoipStatus> = {}): GeoipStatus => ({
  enabled: true,
  available: true,
  source: 'DB-IP Lite Country (CC BY 4.0)',
  installed_month: '2026-12',
  installed_asn_month: '2026-12',
  path: '/var/lib/ployrix-gateway-geoip/dbip-country-lite-2026-12.mmdb',
  asn_path: '/var/lib/ployrix-gateway-geoip/dbip-asn-lite-2026-12.mmdb',
  managed: true,
  last_check: 1_000_000,
  last_error: null,
  next_check: 1_086_400,
  attribution: { text: 'IP geolocation by DB-IP', url: 'https://db-ip.com' },
  ...o,
});

describe('status lines', () => {
  it('say what is installed and when it was checked', () => {
    expect(statusLines(status(), 1_000_600)).toEqual(['Installed: DB-IP Lite 2026-12.', 'Last check 10 min ago.', 'Next check in 23 h.']);
  });
  it('handle nothing installed and nothing checked', () => {
    expect(statusLines(status({ installed_month: null, last_check: null, next_check: null }))).toEqual(['No DB-IP database installed yet.', 'Not checked yet.']);
    expect(statusLines(status({ enabled: false, installed_month: null, last_check: null, next_check: null }))).toEqual(['No DB-IP database installed yet.', 'Never checked.']);
  });
  it('tell when the network database is not from the same month', () => {
    expect(statusLines(status({ installed_asn_month: null }), 1_000_600)[1]).toMatch(/No network database/);
    expect(statusLines(status({ installed_asn_month: '2026-11' }), 1_000_600)[1]).toBe('Network database: 2026-11.');
  });
  it('show no next check while updates are off', () => {
    expect(statusLines(status({ enabled: false }), 1_000_600).some((l) => l.startsWith('Next check'))).toBe(false);
  });
  it('carry the error of the last check', () => {
    expect(lastError(status())).toBe('');
    expect(lastError(status({ last_error: 'DB-IP answered 503' }))).toBe('DB-IP answered 503');
  });
});

describe('update result', () => {
  it('tells what happened', () => {
    expect(outcomeMessage({ month: '2026-12', downloaded: true, applied: true })).toBe('Updated to 2026-12 and applied.');
    expect(outcomeMessage({ month: '2026-12', downloaded: true, applied: false })).toMatch(/left as it is/);
    expect(outcomeMessage({ month: '2026-12', downloaded: false, applied: false })).toBe('Already up to date (2026-12).');
    expect(outcomeMessage({ month: '2026-12', downloaded: false, applied: true })).toBe('The configuration now uses 2026-12.');
  });
  it('flags a changed configuration so the draft is reloaded', () => {
    expect(configChanged({ month: 'x', downloaded: true, applied: true })).toBe(true);
    expect(configChanged({ month: 'x', downloaded: true, applied: false })).toBe(false);
  });
});

describe('the path field', () => {
  it('is managed and read-only while updates are on', () => {
    expect(pathField(status(), '/own.mmdb')).toEqual({ value: status().path, readonly: true });
    expect(pathField(status(), '', 'asn_path')).toEqual({ value: status().asn_path, readonly: true });
    expect(pathField(status({ path: null }), '/own.mmdb')).toEqual({ value: '', readonly: true });
  });
  it('is the operator’s own while updates are off or not offered', () => {
    expect(pathField(status({ enabled: false }), '/own.mmdb')).toEqual({ value: '/own.mmdb', readonly: false });
    expect(pathField(status({ available: false }), '/own.mmdb')).toEqual({ value: '/own.mmdb', readonly: false });
    expect(pathField(null, '/own.mmdb')).toEqual({ value: '/own.mmdb', readonly: false });
  });
});

describe('attribution', () => {
  it('links only to DB-IP', () => {
    expect(attributionLink(status())).toEqual({ text: 'IP geolocation by DB-IP', url: 'https://db-ip.com' });
    expect(attributionLink(status({ attribution: null }))).toBeNull();
    expect(attributionLink(null)).toBeNull();
    expect(attributionLink(status({ attribution: { text: 'x', url: 'javascript:alert(1)' } }))).toEqual({ text: 'x', url: '' });
  });
});
