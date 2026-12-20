import type { Entry } from './palette';
import type { Permission } from './types';
import type { HiddenSection } from './modules';
import { navVisible } from './nav';

/** What the palette can open or run, for the permissions of the signed-in account. */
export function nav(can: (p: Permission) => boolean, hidden: readonly HiddenSection[] = []): Entry[] {
  const pages: Entry[] = navVisible(can, hidden).map((n) => ({ id: n.href.slice(1), group: 'Go to', title: n.label, ...(n.group ? { subtitle: n.group } : {}), href: `#${n.href}`, icon: n.icon }));
  const sub: Entry[] = [
    ...(can('users') ? [{ id: 'security/users', group: 'Go to' as const, title: 'Users', subtitle: 'Security', href: '#/security/users', icon: 'users' }] : []),
    { id: 'security/tokens', group: 'Go to', title: 'API tokens', subtitle: 'Security', href: '#/security/tokens', icon: 'key' },
    ...(can('audit') ? [{ id: 'security/audit', group: 'Go to' as const, title: 'Audit log', subtitle: 'Security', href: '#/security/audit', icon: 'clock' }] : []),
    ...(can('settings') ? [{ id: 'settings/email', group: 'Go to' as const, title: 'Email', subtitle: 'Settings', href: '#/settings/email', icon: 'mail' }] : []),
    ...(can('backups') ? [{ id: 'settings/backups', group: 'Go to' as const, title: 'Backups', subtitle: 'Settings', href: '#/settings/backups', icon: 'backups' }] : []),
    ...(can('read') ? [{ id: 'settings/modules', group: 'Go to' as const, title: 'Modules', subtitle: 'Settings', href: '#/settings/modules', icon: 'modules' }] : []),
    ...(can('settings') ? [{ id: 'settings/system', group: 'Go to' as const, title: 'System', subtitle: 'Settings', href: '#/settings/system', icon: 'settings' }] : []),
    { id: 'settings/account', group: 'Go to', title: 'My account', subtitle: 'Settings', href: '#/settings/account', icon: 'user' },
  ];
  return [
    ...pages,
    ...sub,
    { id: 'theme:light', group: 'Actions', title: 'Light theme', action: 'theme:light', icon: 'sun' },
    { id: 'theme:dark', group: 'Actions', title: 'Dark theme', action: 'theme:dark', icon: 'moon' },
    { id: 'signout', group: 'Actions', title: 'Sign out', action: 'signout', icon: 'logout' },
  ];
}
