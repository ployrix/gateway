import { relative } from './format';

/** What `GET /geoip/status` answers. */
export interface GeoipStatus {
  enabled: boolean;
  /** The panel was started with a geoip directory; without it updates are not offered. */
  available: boolean;
  source: string;
  /** `YYYY-MM` of the newest installed file, or null. */
  installed_month: string | null;
  /** The same for the network (ASN) database. */
  installed_asn_month: string | null;
  /** The databases the gateway is configured with, or the installed files. */
  path: string | null;
  asn_path: string | null;
  managed: boolean;
  last_check: number | null;
  last_error: string | null;
  next_check: number | null;
  /** Shown whenever the database is DB-IP's (CC BY 4.0). */
  attribution: { text: string; url: string } | null;
}

/** What `POST /geoip/update-now` answers. */
export interface GeoipOutcome {
  month: string;
  downloaded: boolean;
  applied: boolean;
}

/** The status line: what is installed, when it was last looked at, and what went wrong. */
export function statusLines(s: GeoipStatus, now?: number): string[] {
  const lines: string[] = [];
  lines.push(s.installed_month ? `Installed: DB-IP Lite ${s.installed_month}.` : 'No DB-IP database installed yet.');
  if (s.installed_month && s.installed_asn_month !== s.installed_month) lines.push(s.installed_asn_month ? `Network database: ${s.installed_asn_month}.` : 'No network database installed yet.');
  if (s.last_check == null) lines.push(s.enabled ? 'Not checked yet.' : 'Never checked.');
  else lines.push(`Last check ${relative(s.last_check, now)}.`);
  if (s.enabled && s.next_check != null) lines.push(`Next check ${relative(s.next_check, now)}.`);
  return lines;
}

/** The error of the last check, if the last check failed. */
export const lastError = (s: GeoipStatus): string => s.last_error ?? '';

/** The toast after "Update now". */
export function outcomeMessage(o: GeoipOutcome): string {
  if (o.downloaded) return o.applied ? `Updated to ${o.month} and applied.` : `Downloaded ${o.month}; the configuration was left as it is.`;
  return o.applied ? `The configuration now uses ${o.month}.` : `Already up to date (${o.month}).`;
}

/**
 * The path field: while automatic updates are on, the path is managed (shown, not editable); the form's own
 * value is kept for when they are turned off.
 */
export function pathField(s: GeoipStatus | null, formPath: string, which: 'path' | 'asn_path' = 'path'): { value: string; readonly: boolean } {
  if (s?.enabled && s.available) return { value: s[which] ?? '', readonly: true };
  return { value: formPath, readonly: false };
}

/** Whether the configuration the panel holds is stale after an update (the server applied a new version). */
export const configChanged = (o: GeoipOutcome): boolean => o.applied;

/** Only an https link to DB-IP is shown as a link. */
export function attributionLink(s: GeoipStatus | null): { text: string; url: string } | null {
  const a = s?.attribution;
  if (!a) return null;
  return a.url === 'https://db-ip.com' ? a : { text: a.text, url: '' };
}
