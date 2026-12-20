// Application presets: the request for `POST /presets/plan`. The engine (actions, cache,
// guards, checks) is the server's (`admin::presets`); this only shapes the form.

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
