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
}

export const NAV: NavItem[] = [
  { href: '/overview', label: 'Overview', icon: 'overview', needs: 'read' },
  { href: '/traffic', label: 'Traffic', icon: 'traffic', needs: 'read' },
  { href: '/cache', label: 'Cache', icon: 'inbox', needs: 'read' },
  { href: '/doctor', label: 'Doctor', icon: 'doctor', needs: 'read' },
  { href: '/config', label: 'Configuration', icon: 'config', needs: 'read' },
  { href: '/containers', label: 'Containers', icon: 'boxes', needs: 'read' },
  { href: '/sites', label: 'Static sites', icon: 'inbox', needs: 'read' },
  { href: '/security', label: 'Security', icon: 'security' },
  { href: '/settings', label: 'Settings', icon: 'settings' },
  // Pages of optional modules, grouped under the module's name.
  { href: '/api-gateway/consumers', label: 'Consumers', icon: 'users', needs: 'read', group: 'API Gateway' },
  { href: '/api-gateway/analytics', label: 'Analytics', icon: 'chart', needs: 'read', group: 'API Gateway' },
  { href: '/api-gateway/providers', label: 'Identity providers', icon: 'key', needs: 'read', group: 'API Gateway' },
  { href: '/ai-gateway/overview', label: 'Overview', icon: 'sparkles', needs: 'read', group: 'AI Gateway' },
  { href: '/ai-gateway/providers', label: 'Providers', icon: 'server', needs: 'read', group: 'AI Gateway' },
  { href: '/ai-gateway/models', label: 'Models', icon: 'boxes', needs: 'read', group: 'AI Gateway' },
  { href: '/ai-gateway/pricing', label: 'Pricing', icon: 'tag', needs: 'read', group: 'AI Gateway' },
  { href: '/ai-gateway/budgets', label: 'Budgets', icon: 'wallet', needs: 'read', group: 'AI Gateway' },
  { href: '/ai-gateway/usage', label: 'Usage and cost', icon: 'chart', needs: 'read', group: 'AI Gateway' },
  { href: '/security/waf/overview', label: 'Overview', icon: 'security', needs: 'read', group: 'Web application firewall' },
  { href: '/security/waf/policies', label: 'Policies', icon: 'config', needs: 'read', group: 'Web application firewall' },
  { href: '/security/waf/events', label: 'Events', icon: 'clock', needs: 'read', group: 'Web application firewall' },
  { href: '/security/waf/endpoint', label: 'WAF endpoint', icon: 'server', needs: 'settings', group: 'Web application firewall' },
];

/** Entries the account may open, without pages of modules that are off (`hidden`, from the module store). */
export const navVisible = (can: (p: Permission) => boolean, hidden: readonly HiddenSection[] = []) =>
  filterNav(NAV.filter((n) => !n.needs || can(n.needs)), hidden);

export interface NavGroup {
  /** null: entries without a group. */
  title: string | null;
  items: NavItem[];
}

/** Consecutive entries with the same group, in order. */
export function navGroups(items: readonly NavItem[]): NavGroup[] {
  const out: NavGroup[] = [];
  for (const i of items) {
    const g = i.group ?? null;
    const last = out[out.length - 1];
    if (last && last.title === g) last.items.push(i);
    else out.push({ title: g, items: [i] });
  }
  return out;
}

/** Whether an entry is the page at `path` (`router.path`): grouped entries match their own sub-page. */
export function navActive(item: NavItem, path: readonly string[]): boolean {
  const parts = path.filter(Boolean);
  const here = `/${parts.join('/')}`;
  if (!item.group) {
    if (item.href !== `/${parts[0] ?? 'overview'}`) return false;
    // A module's pages nested under this section (`/security/waf/...`) are their own entries.
    const nested = NAV.some((n) => n.group && (here === n.href || here.startsWith(`${n.href}/`) || (parts.length === 2 && n.href.startsWith(`${here}/`))));
    return !nested;
  }
  if (here === item.href || here.startsWith(`${item.href}/`)) return true;
  // A bare section address shows its first page.
  if (parts.length === 1 && NAV.some((n) => !n.group && n.href === here)) return false;
  return parts.length <= 2 && NAV.find((n) => n.href.startsWith(`${here}/`))?.href === item.href;
}
