// Alerts: words and order for what the panel's watcher found.
import type { Tone } from '../components/StatusBadge.svelte';
import type { Alert, AlertKind, Alerts, AlertTest, WebhookFormat } from './types';

export const KIND_LABEL: Record<AlertKind, string> = {
  gateway: 'Gateway not answering',
  certificates: 'Certificates',
  targets: 'Applications not answering',
  nodes: 'Other nodes',
  backups: 'Backups',
  disk: 'Disk space',
};

/** Open problems first (the server lists the worst first), then those that ended. */
export function alertRows(a: Alerts): Alert[] {
  return [...a.open, ...a.ended];
}

export function alertState(a: Alert): { tone: Tone; text: string } {
  if (a.ended_at !== null) return { tone: 'ok', text: 'Solved' };
  return a.critical ? { tone: 'bad', text: 'Critical' } : { tone: 'warn', text: 'Warning' };
}

/** Addresses as typed: one per line, commas and semicolons work too; each once. */
export function parseRecipients(text: string): string[] {
  return [...new Set(text.split(/[\s,;]+/).filter(Boolean))];
}

export function webhookHint(f: WebhookFormat): string {
  switch (f) {
    case 'slack':
      return 'The URL of an incoming webhook.';
    case 'discord':
      return 'Channel settings, Integrations, Webhooks, Copy URL.';
    case 'telegram':
      return 'https://api.telegram.org/bot<token>/sendMessage';
    case 'json':
      return 'Gets a POST with the alerts as JSON.';
  }
}

/** What a test reached, in one sentence. */
export function testResult(t: AlertTest): { ok: boolean; text: string } {
  const good: string[] = [];
  const bad: string[] = [];
  if (t.mail?.error) bad.push(`Email failed: ${t.mail.error}`);
  else if (t.mail) good.push(t.mail.sent_to?.length ? `Email sent to ${t.mail.sent_to.join(', ')}` : 'No address to send to');
  if (t.webhook?.error) bad.push(`Webhook failed: ${t.webhook.error}`);
  else if (t.webhook) good.push('Webhook reached');
  return { ok: bad.length === 0, text: `${[...bad, ...good].join('. ')}.` };
}
