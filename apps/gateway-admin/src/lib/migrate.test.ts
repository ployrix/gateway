import { describe, expect, it } from 'vitest';
import { MAX_TEXT, migrateProblem, splitReport } from './migrate';

describe('migration assistant', () => {
  it('checks the text', () => {
    expect(migrateProblem('  ')).toBe('Paste the configuration or choose a file.');
    expect(migrateProblem('server {}')).toBeNull();
    expect(migrateProblem('x'.repeat(MAX_TEXT + 1))).toBe('The configuration is larger than 256 KiB.');
    expect(migrateProblem('ü'.repeat(MAX_TEXT / 2 + 1))).toBe('The configuration is larger than 256 KiB.');
  });

  it('splits the report', () => {
    const r = splitReport([
      { at: 'line 1', what: 'if ($x)', reason: 'conditions are not converted', harmless: false },
      { at: 'line 2', what: 'sendfile on', reason: "the gateway's own setting applies", harmless: true },
    ]);
    expect(r.review.map((i) => i.what)).toEqual(['if ($x)']);
    expect(r.defaults.map((i) => i.what)).toEqual(['sendfile on']);
  });
});
