import { describe, expect, it } from 'vitest';
import tokensPanel from '../pages/security/TokensPanel.svelte?raw';
import { scopeLabel } from './scopes';
import { PERMISSIONS } from './types';

describe('token scopes', () => {
  it('names every scope checkbox by its scope, never the default "on"', () => {
    const names = PERMISSIONS.map(scopeLabel);
    expect(new Set(names).size).toBe(PERMISSIONS.length);
    for (const [i, p] of PERMISSIONS.entries()) expect(names[i]).toContain(p);
    expect(scopeLabel('config_write')).toBe('Change the configuration (config_write)');
    // The dialog's checkboxes carry that name.
    expect(tokensPanel).toMatch(/<input type="checkbox" aria-label=\{scopeLabel\(p\)\}/);
  });
});
