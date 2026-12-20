import { describe, expect, it } from 'vitest';
import { domainRequest, type DomainForm } from './domains';

const base: DomainForm = { domain: ' Example.com. ', canonical: 'www', https: true, redirectStatus: 308, upstream: 'app', target: '' };

describe('domainRequest', () => {
  it('normalizes the name and sends an existing upstream', () => {
    expect(domainRequest(base)).toEqual({ domain: 'example.com', canonical: 'www', https: true, redirect_status: 308, upstream: 'app' });
  });
  it('sends a new target instead of an upstream', () => {
    expect(domainRequest({ ...base, upstream: '', target: '10.0.0.5:8080' })).toMatchObject({ target: '10.0.0.5:8080' });
  });
  it('refuses both, neither, no domain and other statuses', () => {
    expect(typeof domainRequest({ ...base, target: '1.2.3.4:80' })).toBe('string');
    expect(typeof domainRequest({ ...base, upstream: '' })).toBe('string');
    expect(typeof domainRequest({ ...base, domain: ' ' })).toBe('string');
    expect(typeof domainRequest({ ...base, redirectStatus: 303 })).toBe('string');
  });
});
