// Security header profiles (`middlewares.security_headers` and the document's default
// `security_headers`, crates/config `SecurityHeaders`). The panel picks the profile; the fields of
// `custom` (CSP, COOP, CORP, HSTS details) are edited in the configuration document and kept here.
import { isObject, type Item } from './gwconfig';

export const SECURITY_PROFILES = ['disabled', 'standard', 'strict', 'custom'] as const;
export type SecurityProfile = (typeof SECURITY_PROFILES)[number];

/** What each profile sends, for the select and its hint. */
export const SECURITY_PROFILE_TEXT: Record<SecurityProfile, { label: string; hint: string }> = {
  disabled: { label: 'Disabled', hint: 'No security headers.' },
  standard: {
    label: 'Standard',
    hint: 'nosniff, Referrer-Policy strict-origin-when-cross-origin, X-Frame-Options SAMEORIGIN, and on HTTPS HSTS for one year (no subdomains, no preload).',
  },
  strict: {
    label: 'Strict',
    hint: 'Standard with HSTS for two years including subdomains, and Permissions-Policy browsing-topics=() (turns off the Topics ad API only). Every subdomain must serve HTTPS.',
  },
  custom: {
    label: 'Custom (fields in the configuration document)',
    hint: 'Standard, changed by the fields set in the document; the only profile that can send CSP, COOP and CORP.',
  },
};

/** The profile a stored setting names; `''` when there is none. */
export function securityProfileOf(v: unknown): SecurityProfile | '' {
  const p = isObject(v) ? v.profile : undefined;
  return (SECURITY_PROFILES as readonly unknown[]).includes(p) ? (p as SecurityProfile) : '';
}

/**
 * The setting to write for `choice` (`''`: none). Custom keeps the stored fields; any other profile
 * is written alone, since the gateway refuses the custom fields with it.
 */
export function toSecurityHeaders(original: unknown, choice: SecurityProfile | ''): Item | undefined {
  if (choice === '') return undefined;
  if (choice === 'custom' && isObject(original)) return { ...original, profile: 'custom' };
  return { profile: choice };
}
