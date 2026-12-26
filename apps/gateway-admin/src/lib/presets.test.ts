import { describe, expect, it } from 'vitest';
import { apps, presetRequest, rootHint, routeUpstreams, servesFiles, type PresetForm } from './presets';

const base: PresetForm = { route: 'site', app: 'wordpress', root: '', fpm: '', fpmRoot: '', upstream: 'app' };

describe('presetRequest', () => {
  it('sends only the fields the kind uses', () => {
    expect(presetRequest({ ...base, root: ' /srv/wp ', fpm: 'unix:/run/php/fpm.sock' })).toEqual({ route: 'site', app: 'wordpress', root: '/srv/wp', fpm: 'unix:/run/php/fpm.sock' });
    expect(presetRequest({ ...base, app: 'spa', root: '/srv/spa', fpm: 'ignored' })).toEqual({ route: 'site', app: 'spa', root: '/srv/spa' });
    expect(presetRequest({ ...base, app: 'node', root: '/ignored' })).toEqual({ route: 'site', app: 'node', upstream: 'app' });
    expect(presetRequest({ ...base, app: 'node', upstream: '' })).toEqual({ route: 'site', app: 'node' });
  });

  it('says what is missing', () => {
    expect(presetRequest(base)).toContain('document root');
    expect(presetRequest({ ...base, root: 'srv' })).toContain('absolute');
    expect(presetRequest({ ...base, root: '/srv' })).toContain('PHP-FPM');
  });
});

describe('what the form says before the preview', () => {
  it('names the folders that only an owner can, for every application', () => {
    const only = 'Only an owner can name a folder outside /srv and /var/www.';
    for (const app of apps.filter(servesFiles)) {
      expect(rootHint(app, false), app).toContain(only);
      expect(rootHint(app, true), app).not.toContain('owner');
    }
    expect(rootHint('laravel', false)).toBe(`Laravel serves its public/ folder, for example /var/www/app/public. ${only}`);
  });

  it('offers the upstreams of the route\'s tenant, since the gateway refuses all others', () => {
    const doc = { upstreams: [{ id: 'panel', tenant: 'system' }, { id: 'app', tenant: 't' }], routes: [{ id: 'panel', tenant: 'system' }, { id: 'docs', tenant: 't' }] };
    expect(routeUpstreams(doc, 'docs')).toEqual(['app']);
    expect(routeUpstreams(doc, 'panel')).toEqual(['panel']);
    expect(routeUpstreams(null, 'docs')).toEqual([]);
  });
});
