import type { IconName } from '../components/Icon.svelte';
import { filterNav, type HiddenSection } from './modules';
import type { Permission } from './types';

export interface NavItem {
  href: string;
  label: string;
  icon: IconName;
  needs?: Permission;
  /** Entries of a group are listed under its title (a module's pages). */
  group?: string;
  /** A plain heading for core pages (Routing, Changes…); unlike `group`, not a module. */
  section?: string;
  /** Other addresses this entry stands for (a tab of the same page). */
  also?: string[];
}

// Everyday work first; module pages under their module's name; accounts and settings last.
export const NAV: NavItem[] = [
  { href: '/overview', label: 'Overview', icon: 'overview', needs: 'read' },
  { href: '/traffic', label: 'Traffic', icon: 'traffic', needs: 'read' },
  { href: '/config/routes', label: 'Routes', icon: 'route', needs: 'read', section: 'Routing' },
  { href: '/config/upstreams', label: 'Upstreams', icon: 'server', needs: 'read', section: 'Routing' },
  { href: '/containers', label: 'Containers', icon: 'boxes', needs: 'read', section: 'Routing' },
  { href: '/sites', label: 'Static sites', icon: 'globe', needs: 'read', section: 'Routing' },
  { href: '/config/certificates', label: 'Certificates', icon: 'lock', needs: 'read', section: 'Routing', also: ['/config/acme'] },
  { href: '/config/listeners', label: 'Listeners', icon: 'plug', needs: 'read', section: 'Routing', also: ['/config/tcp', '/config/udp'] },
  { href: '/config/versions', label: 'History and rollback', icon: 'history', needs: 'read', section: 'Changes' },
  { href: '/config/settings', label: 'Gateway settings', icon: 'config', needs: 'read', section: 'Changes', also: ['/config/sets', '/config/json'] },
  { href: '/requests', label: 'Live requests', icon: 'eye', needs: 'requests', section: 'Diagnose' },
  { href: '/doctor', label: 'Doctor', icon: 'doctor', needs: 'read', section: 'Diagnose' },
  { href: '/cache', label: 'Cache', icon: 'database', needs: 'read', section: 'Diagnose' },
  // Pages of optional modules, grouped under the module's name.
  { href: '/api-gateway/consumers', label: 'Consumers', icon: 'users', needs: 'read', group: 'API Gateway' },
  { href: '/api-gateway/analytics', label: 'Analytics', icon: 'chart', needs: 'read', group: 'API Gateway' },
  { href: '/api-gateway/providers', label: 'Identity providers', icon: 'key', needs: 'read', group: 'API Gateway' },
  { href: '/ai-gateway/overview', label: 'AI summary', icon: 'sparkles', needs: 'read', group: 'AI Gateway' },
  { href: '/ai-gateway/providers', label: 'Providers', icon: 'server', needs: 'read', group: 'AI Gateway' },
  { href: '/ai-gateway/models', label: 'Models', icon: 'boxes', needs: 'read', group: 'AI Gateway' },
  { href: '/ai-gateway/pricing', label: 'Pricing', icon: 'tag', needs: 'read', group: 'AI Gateway' },
  { href: '/ai-gateway/budgets', label: 'Budgets', icon: 'wallet', needs: 'read', group: 'AI Gateway' },
  { href: '/ai-gateway/usage', label: 'Usage and cost', icon: 'chart', needs: 'read', group: 'AI Gateway' },
  { href: '/security/waf/overview', label: 'Firewall status', icon: 'security', needs: 'read', group: 'Web application firewall' },
  { href: '/security/waf/policies', label: 'Policies', icon: 'config', needs: 'read', group: 'Web application firewall' },
  { href: '/security/waf/events', label: 'Events', icon: 'clock', needs: 'read', group: 'Web application firewall' },
  { href: '/security/waf/endpoint', label: 'WAF endpoint', icon: 'server', needs: 'settings', group: 'Web application firewall' },
  { href: '/security', label: 'Users and access', icon: 'users', section: 'Administration' },
  { href: '/settings', label: 'Settings', icon: 'settings', section: 'Administration' },
];

/** Entries the account may open, without pages of modules that are off (`hidden`, from the module store). */
export const navVisible = (can: (p: Permission) => boolean, hidden: readonly HiddenSection[] = []) =>
  filterNav(NAV.filter((n) => !n.needs || can(n.needs)), hidden);

export interface NavGroup {
  /** null: entries without a group. */
  title: string | null;
  items: NavItem[];
}

/** Consecutive entries with the same group or section, in order. */
export function navGroups(items: readonly NavItem[]): NavGroup[] {
  const out: NavGroup[] = [];
  for (const i of items) {
    const g = i.group ?? i.section ?? null;
    const last = out[out.length - 1];
    if (last && last.title === g) last.items.push(i);
    else out.push({ title: g, items: [i] });
  }
  return out;
}

/** The entry that stands for the page at `path` (`router.path`), or undefined. */
export function navCurrent(path: readonly string[], items: readonly NavItem[] = NAV): NavItem | undefined {
  const parts = path.filter(Boolean);
  const here = `/${parts.length ? parts.join('/') : 'overview'}`;
  let best: NavItem | undefined;
  let score = -1;
  for (const n of items) {
    for (const h of [n.href, ...(n.also ?? [])]) {
      // The page itself beats a sub-page's first entry (`/security`), which beats an ancestor.
      const s = here === h ? h.length + 1 : h.startsWith(`${here}/`) ? here.length + 0.5 : here.startsWith(`${h}/`) ? h.length : -1;
      if (s > score) {
        score = s;
        best = n;
      }
    }
  }
  return best;
}

/** Whether an entry is the page at `path` (`router.path`): a bare section address shows its first page. */
export function navActive(item: NavItem, path: readonly string[]): boolean {
  return navCurrent(path) === item;
}
