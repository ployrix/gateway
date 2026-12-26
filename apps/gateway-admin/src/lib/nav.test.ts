import { describe, expect, it } from 'vitest';
import { NAV, navCurrent, navGroups } from './nav';

const at = (...path: string[]) => navCurrent(path)?.label;

describe('navigation', () => {
  it('has no two entries with the same label, so the palette and the sidebar never repeat "Overview"', () => {
    const labels = NAV.map((n) => n.label);
    expect(new Set(labels).size).toBe(labels.length);
  });
  it('lights the entry of each configuration tab, the advanced tabs under their entry', () => {
    expect(at('config')).toBe('Routes');
    expect(at('config', 'upstreams')).toBe('Upstreams');
    expect(at('config', 'acme')).toBe('Certificates');
    expect(at('config', 'tcp')).toBe('Listeners');
    expect(at('config', 'udp')).toBe('Listeners');
    expect(at('config', 'versions')).toBe('History and rollback');
    expect(at('config', 'json')).toBe('Gateway settings');
    expect(at('config', 'sets')).toBe('Gateway settings');
  });
  it('keeps old deep links working: bare sections, sub-pages and the default page', () => {
    expect(at()).toBe('Overview');
    expect(at('overview')).toBe('Overview');
    expect(at('security', 'users')).toBe('Users and access');
    expect(at('security', 'waf')).toBe('Firewall status');
    expect(at('settings', 'modules')).toBe('Settings');
    expect(at('nowhere')).toBeUndefined();
  });
  it('groups core pages under plain headings and module pages under the module', () => {
    expect(navGroups(NAV).map((g) => g.title)).toEqual([null, 'Routing', 'Changes', 'Diagnose', 'API Gateway', 'AI Gateway', 'Web application firewall', 'Administration']);
  });
});
