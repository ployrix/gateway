import { describe, expect, it } from 'vitest';
import { presetRequest, type PresetForm } from './presets';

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
