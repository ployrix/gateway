import { describe, expect, it } from 'vitest';
import { countHealth, HEALTH_BADGE, healthSummary, healthTone, liveTarget, targetHealth } from './health';

describe('target health', () => {
  it('reads the state the gateway names', () => {
    expect(targetHealth({ healthy: true, health: 'healthy' })).toBe('healthy');
    expect(targetHealth({ healthy: false, health: 'unhealthy' })).toBe('unhealthy');
    expect(targetHealth({ healthy: false, health: 'failing' })).toBe('failing');
  });

  it('never takes an unchecked target for a healthy one', () => {
    expect(targetHealth({ healthy: true, health: 'unchecked' })).toBe('unchecked');
    expect(HEALTH_BADGE.unchecked).toEqual({ tone: 'neutral', text: 'Unchecked', title: 'This upstream has no health check' });
    expect(HEALTH_BADGE.failing).toMatchObject({ tone: 'bad', text: 'Failing' });
  });

  it('falls back to the boolean of older gateways', () => {
    expect(targetHealth({ healthy: true })).toBe('healthy');
    expect(targetHealth({ healthy: false })).toBe('unhealthy');
    expect(targetHealth({ healthy: true, health: 'draining' as never })).toBe('healthy');
  });

  it('counts each state and leaves empty ones out of the sentence', () => {
    const c = countHealth(['healthy', 'unchecked', 'healthy']);
    expect(c).toEqual({ healthy: 2, unhealthy: 0, failing: 0, unchecked: 1 });
    expect(healthSummary(c)).toBe('2 healthy, 1 unchecked');
    expect(healthSummary(countHealth(['failing', 'unhealthy', 'healthy', 'unchecked']))).toBe('1 healthy, 1 unhealthy, 1 failing, 1 unchecked');
    expect(healthSummary(countHealth([]))).toBe('');
  });

  it('colours a group by what is known', () => {
    expect(healthTone(countHealth([]))).toBe('neutral');
    expect(healthTone(countHealth(['healthy', 'healthy']))).toBe('ok');
    expect(healthTone(countHealth(['unchecked', 'unchecked']))).toBe('neutral');
    expect(healthTone(countHealth(['healthy', 'unchecked']))).toBe('ok');
    expect(healthTone(countHealth(['healthy', 'unhealthy']))).toBe('warn');
    expect(healthTone(countHealth(['failing', 'unchecked']))).toBe('warn');
    expect(healthTone(countHealth(['failing', 'unhealthy']))).toBe('bad');
  });
});

describe('the live state of a configured target', () => {
  const t = (address: string, health: 'healthy' | 'unhealthy', name?: string) => ({ address, name, healthy: health === 'healthy', health, responses: {} });
  const status = { upstreams: [{ id: 'u', targets: [t('10.0.0.1:80', 'healthy'), t('10.0.0.2:80', 'healthy', 'web:80'), t('10.0.0.3:80', 'unhealthy', 'web:80'), t('https://10.0.0.4:443', 'healthy'), t('https://[fd00::1]:8443', 'healthy'), t('https://10.0.0.5:443', 'healthy', 'app.internal:443')] }] };
  it('is found by address, by name and over https', () => {
    for (const [asked, found] of [['10.0.0.1:80', '10.0.0.1:80'], ['Web:80', '10.0.0.3:80'], ['https://10.0.0.4', 'https://10.0.0.4:443'], ['https://10.0.0.4/', 'https://10.0.0.4:443'], ['https://[fd00::1]:8443', 'https://[fd00::1]:8443'], ['https://App.internal', 'https://10.0.0.5:443']] as const)
      expect(liveTarget(status, 'u', asked)?.address, asked).toBe(found);
  });
  it('is unknown for others', () => {
    expect(liveTarget(status, 'u', '10.0.0.9:80')).toBeNull();
    expect(liveTarget(status, 'v', '10.0.0.1:80')).toBeNull();
    expect(liveTarget(null, 'u', '10.0.0.1:80')).toBeNull();
  });
});
