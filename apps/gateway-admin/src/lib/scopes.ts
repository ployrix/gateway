import type { Permission } from './types';

const LABELS: Record<Permission, string> = {
  read: 'Read',
  config_write: 'Change the configuration',
  certificates: 'Certificates',
  users: 'Users',
  settings: 'Settings',
  backups: 'Backups',
  audit: 'Audit log',
  requests: "Watch visitors' requests",
};

/** The accessible name of a token scope's checkbox: what it allows, and its id. */
export function scopeLabel(p: Permission): string {
  return `${LABELS[p]} (${p})`;
}
