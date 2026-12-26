import { describe, expect, it } from 'vitest';
import { addHint, percentText, rolloutRequest, shares } from './rollout';

describe('canary rollout', () => {
  it('reads shares from weights', () => {
    expect(shares([{ address: 'a', weight: 3 }, { address: 'b', weight: 1 }]).map((s) => s.percent)).toEqual([75, 25]);
    expect(shares([{ address: 'a' }, { address: 'b' }]).map((s) => s.percent)).toEqual([50, 50]);
    expect(shares([])).toEqual([]);
  });

  it('builds the request from chosen and added targets', () => {
    expect(rolloutRequest('app', ['10.0.0.2:80'], ' 10.0.0.9:80, 10.0.0.2:80\n', 10)).toEqual({ upstream: 'app', canary: ['10.0.0.2:80', '10.0.0.9:80'], percent: 10 });
    expect(rolloutRequest('app', [], '  ', 10)).toBe('Choose or add at least one canary target.');
    expect(rolloutRequest('app', ['a:1'], '', 101)).toBe('The share is a whole percent from 0 to 100.');
    expect(rolloutRequest('app', ['a:1'], '', 2.5)).toBe('The share is a whole percent from 0 to 100.');
  });

  it('says before the preview what only an owner can add', () => {
    expect(addHint(false)).toMatch(/10\.0\.0\.9:8080\. Only an owner can name a socket or an address on the gateway's own machine\.$/);
    expect(addHint(true)).toMatch(/10\.0\.0\.9:8080\.$/);
  });

  it('prints percents', () => {
    expect(percentText(25)).toBe('25%');
    expect(percentText(100 / 3)).toBe('33.3%');
  });
});
