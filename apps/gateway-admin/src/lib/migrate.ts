import type { MigrateSource, NotConverted } from './api';

/** Largest text the server takes (256 KiB). */
export const MAX_TEXT = 256 * 1024;

export const SOURCES: { value: MigrateSource; label: string; hint: string }[] = [
  { value: 'nginx', label: 'NGINX', hint: 'The http block or the server blocks (sites-enabled, conf.d). Included files are not read: paste them too.' },
  { value: 'traefik', label: 'Traefik', hint: 'The dynamic configuration as JSON (convert YAML with yq -o=json), or the answer of /api/rawdata.' },
  { value: 'caddy', label: 'Caddy', hint: 'JSON: the output of caddy adapt --config Caddyfile, or /config/ from the admin API.' },
];

/** What the form is missing, or null. */
export function migrateProblem(text: string): string | null {
  if (!text.trim()) return 'Paste the configuration or choose a file.';
  if (new TextEncoder().encode(text).length > MAX_TEXT) return 'The configuration is larger than 256 KiB.';
  return null;
}

/** Items that need a decision first; the rest are covered by the gateway's defaults. */
export function splitReport(items: NotConverted[]): { review: NotConverted[]; defaults: NotConverted[] } {
  return { review: items.filter((i) => !i.harmless), defaults: items.filter((i) => i.harmless) };
}
