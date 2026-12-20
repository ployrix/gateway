import { parseHash } from './format';

export const PAGES = ['overview', 'doctor', 'traffic', 'cache', 'config', 'containers', 'sites', 'api-gateway', 'ai-gateway', 'security', 'settings'] as const;
export type Page = (typeof PAGES)[number];

class Router {
  path = $state<string[]>([]);
  query = $state(new URLSearchParams());

  constructor() {
    this.read();
    if (typeof window !== 'undefined') window.addEventListener('hashchange', () => this.read());
  }

  private read() {
    const { path, query } = parseHash(location.hash);
    this.path = path;
    this.query = query;
  }

  /** The reset token is moved into memory and the address is cleaned. */
  takeQuery(name: string): string | null {
    const v = this.query.get(name);
    if (v !== null) {
      history.replaceState(null, '', `#/${this.path.join('/')}`);
      this.query = new URLSearchParams();
    }
    return v;
  }

  get page(): Page | 'reset' | 'unknown' {
    const p = this.path[0] ?? 'overview';
    if (p === 'reset') return 'reset';
    return (PAGES as readonly string[]).includes(p) ? (p as Page) : 'unknown';
  }
  get sub(): string {
    return this.path[1] ?? '';
  }
  /** The page under a module's section (`#/security/waf/policies` → `policies`). */
  get leaf(): string {
    return this.path[2] ?? '';
  }
}

export const router = new Router();
export const go = (...parts: string[]) => {
  location.hash = `#/${parts.join('/')}`;
};
