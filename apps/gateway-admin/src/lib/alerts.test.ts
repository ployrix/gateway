import { describe, expect, it } from 'vitest';
import { alertRows, alertState, parseRecipients, testResult } from './alerts';
import type { Alert } from './types';

const alert = (id: number, critical: boolean, ended_at: number | null): Alert => ({ id, kind: 'targets', critical, title: 't', detail: 'd', opened_at: 1, ended_at });

describe('alerts', () => {
  it('lists open problems before those that ended', () => {
    const rows = alertRows({ open: [alert(2, true, null)], ended: [alert(1, true, 5)], enabled: true, told: true });
    expect(rows.map((r) => alertState(r).text)).toEqual(['Critical', 'Solved']);
    expect(alertState(alert(3, false, null))).toEqual({ tone: 'warn', text: 'Warning' });
  });
  it('takes addresses however they are separated, each once', () => {
    expect(parseRecipients(' a@x.test,b@x.test\n\na@x.test; c@x.test ')).toEqual(['a@x.test', 'b@x.test', 'c@x.test']);
    expect(parseRecipients('  \n')).toEqual([]);
  });
  it('says what a test did not reach first', () => {
    expect(testResult({ mail: { sent_to: ['a@x.test'] }, webhook: { error: 'hooks.test answered 404' } })).toEqual({ ok: false, text: 'Webhook failed: hooks.test answered 404. Email sent to a@x.test.' });
    expect(testResult({ mail: null, webhook: { sent: true } })).toEqual({ ok: true, text: 'Webhook reached.' });
  });
});
