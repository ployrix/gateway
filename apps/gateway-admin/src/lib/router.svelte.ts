import { parseHash } from './format';

export const PAGES = ['overview', 'doctor', 'traffic', 'requests', 'cache', 'config', 'containers', 'sites', 'api-gateway', 'ai-gateway', 'security', 'settings'] as const;
export type Page = (typeof PAGES)[number];

/** A page that holds unsaved work: asked before the address leaves it. */
export interface LeaveGuard {
  /** Whether going to this hash would lose the work. */
  blocks: (hash: string) => boolean;
  /** Asks the operator; true discards the work and goes on. */
  confirm: () => Promise<boolean>;
}

class Router {
  path = $state<string[]>([]);
  query = $state(new URLSearchParams());
  private current = '';
  private leaveGuard: LeaveGuard | null = null;

  constructor() {
    this.read();
    if (typeof window !== 'undefined') window.addEventListener('hashchange', () => this.changed());
  }

  /**
   * Every way of moving (links, the command palette, Back and Forward, a typed address) changes
   * the hash, so the guard sits here: the address is put back, and moves on only once confirmed.
   * Returns the cleanup.
   */
  guard(g: LeaveGuard): () => void {
    this.leaveGuard = g;
    return () => {
      if (this.leaveGuard === g) this.leaveGuard = null;
    };
  }

  private changed() {
    const next = location.hash;
    const g = this.leaveGuard;
    if (g && next !== this.current && g.blocks(next)) {
      history.replaceState(null, '', this.current || '#/');
      void g.confirm().then((ok) => {
        if (!ok) return;
        if (this.leaveGuard === g) this.leaveGuard = null;
        location.hash = next;
      });
      return;
    }
    this.read();
  }

  private read() {
    this.current = location.hash;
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
