import { describe, expect, it } from 'vitest';
import { countHealth, HEALTH_BADGE, healthSummary, healthTone, targetHealth } from './health';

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
