// Application presets: the request for `POST /presets/plan`. The engine (actions, cache,
// guards, checks) is the server's (`admin::presets`); this only shapes the form.

import { list, str, type Doc } from './gwconfig';

export const apps = ['wordpress', 'woocommerce', 'laravel', 'node', 'spa', 'static'] as const;
export type AppKind = (typeof apps)[number];

export const appLabels: Record<AppKind, string> = {
  wordpress: 'WordPress',
  woocommerce: 'WooCommerce',
  laravel: 'Laravel',
  node: 'Node (proxied)',
  spa: 'Single-page app',
  static: 'Static site',
};

export const runsPhp = (a: AppKind) => a === 'wordpress' || a === 'woocommerce' || a === 'laravel';
export const servesFiles = (a: AppKind) => a !== 'node';

/** What is said at the document root (the server checks who may name which folder). */
export function rootHint(app: AppKind, owner: boolean): string {
  const what = app === 'laravel' ? 'Laravel serves its public/ folder, for example /var/www/app/public.' : 'Absolute path as the gateway sees it.';
  return owner ? what : `${what} Only an owner can name a folder outside /srv and /var/www.`;
}

/** The upstreams the route can send to: those of its own tenant. */
export function routeUpstreams(doc: Doc | null, route: string): string[] {
  const tenant = str(list(doc ?? {}, 'routes').find((r) => str(r, 'id') === route) ?? {}, 'tenant');
  return list(doc ?? {}, 'upstreams').filter((u) => str(u, 'tenant') === tenant).map((u) => str(u, 'id'));
}

export interface PresetForm {
  route: string;
  app: AppKind;
  root: string;
  fpm: string;
  fpmRoot: string;
  upstream: string;
}

export interface PresetRequest {
  route: string;
  app: AppKind;
  root?: string;
  fpm?: string;
  fpm_root?: string;
  upstream?: string;
}

/** The request (only the fields the kind uses), or a message saying what is missing. */
export function presetRequest(f: PresetForm): PresetRequest | string {
  const r: PresetRequest = { route: f.route, app: f.app };
  const root = f.root.trim();
  if (servesFiles(f.app)) {
    if (!root) return 'Give the document root.';
    if (!root.startsWith('/')) return 'The document root is an absolute path as the gateway sees it.';
    r.root = root;
  }
  if (runsPhp(f.app)) {
    const fpm = f.fpm.trim();
    if (!fpm) return 'Give PHP-FPM: unix:/run/php/php-fpm.sock or host:9000.';
    r.fpm = fpm;
    if (f.fpmRoot.trim()) r.fpm_root = f.fpmRoot.trim();
  }
  if (f.app === 'node' && f.upstream) r.upstream = f.upstream;
  return r;
}
