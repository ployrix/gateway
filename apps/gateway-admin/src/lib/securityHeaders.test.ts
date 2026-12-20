import { describe, expect, it } from 'vitest';
import { securityProfileOf, toSecurityHeaders } from './securityHeaders';

describe('security headers', () => {
  it('reads the profile of a stored setting', () => {
    expect(securityProfileOf({ profile: 'strict' })).toBe('strict');
    expect(securityProfileOf({ profile: 'max' })).toBe('');
    expect(securityProfileOf(undefined)).toBe('');
  });
  it('keeps the custom fields only for custom', () => {
    const stored = { profile: 'custom', content_security_policy: "default-src 'self'" };
    expect(toSecurityHeaders(stored, 'custom')).toEqual(stored);
    expect(toSecurityHeaders(stored, 'standard')).toEqual({ profile: 'standard' });
    expect(toSecurityHeaders({ profile: 'strict' }, 'custom')).toEqual({ profile: 'custom' });
    expect(toSecurityHeaders(stored, '')).toBeUndefined();
    expect(toSecurityHeaders(undefined, 'disabled')).toEqual({ profile: 'disabled' });
  });
});
