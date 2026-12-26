export type Permission = 'read' | 'config_write' | 'certificates' | 'users' | 'settings' | 'backups' | 'audit' | 'requests';
export const PERMISSIONS: Permission[] = ['read', 'config_write', 'certificates', 'users', 'settings', 'backups', 'audit', 'requests'];
export type Role = 'owner' | 'administrator' | 'operator' | 'viewer';
export const ROLES: Role[] = ['owner', 'administrator', 'operator', 'viewer'];

export interface User {
  id: number;
  email: string;
  role: Role;
  mfa_enabled: boolean;
  disabled: boolean;
  created_at: number;
  /** A sign-in found this account's password in known data breaches. */
  password_breached: boolean;
}

export interface AuthState {
  needs_setup: boolean;
  /** `passkey`: at the second step, a passkey can replace the code. */
  session: { signed_in: boolean; next: '' | 'login' | 'mfa' | 'enroll'; passkey?: boolean };
  email_recovery: boolean;
}

export interface Me {
  user: User;
  permissions: Permission[];
  csrf: string | null;
  reauth_until: number | null;
  recovery_codes_left: number;
  /** Modules this build has no code for, with the panel sections they own. */
  not_in_build?: { id: string; title: string; navigation: { path: string; fields?: string[] }[] }[];
}

export interface Enrollment {
  otpauth: string;
  secret: string;
  qr: { side: number; path: string };
}

export interface SessionInfo {
  id: string;
  current: boolean;
  created_at: number;
  last_seen: number;
  ip: string;
  user_agent: string;
  complete: boolean;
}

export interface ConfigError {
  path: string;
  message: string;
}

/**
 * What the gateway knows about a target. `unchecked`: the upstream has no health check, so
 * nothing is known. `failing`: requests failed and the passive breaker holds the target out.
 */
export type TargetHealth = 'healthy' | 'unhealthy' | 'failing' | 'unchecked';
export interface TargetStatus {
  address: string;
  name?: string;
  /** Also true for unchecked targets: read `health` through `targetHealth` (lib/health). */
  healthy: boolean;
  /** Absent on older gateways. */
  health?: TargetHealth;
  /** Why the last health check failed. */
  check_error?: string;
  /** How long it recently took to answer. */
  answers_in_ms?: number;
  /** It has just joined or come back and gets a growing part of its share. */
  starting?: boolean;
  responses: Record<string, number>;
}
export interface UpstreamStatus {
  id: string;
  targets: TargetStatus[];
}
export interface AcmeStatus {
  name: string;
  hosts: string[];
  state: string;
  /** The ACME directory the stored certificate was issued by. */
  issued_by?: string;
  not_after_unix?: number;
  last_error?: string;
  next_attempt_unix?: number;
}
export interface GatewayStatus {
  node_id?: string;
  generation: number;
  revision: string | null;
  applied_at_unix: number | null;
  last_rejected: { at_unix: number; revision: string | null; errors: ConfigError[] } | null;
  listeners: { name: string; address: string }[];
  routes: number;
  certificates: number;
  acme?: AcmeStatus[];
  upstreams: UpstreamStatus[];
  open_connections: number;
  cache?: { memory_bytes: number; disk_bytes?: number };
  /** Certificates whose changed files were refused; the previous certificate is still served. */
  certificate_problems?: { name: string; error: string; at_unix: number }[];
  /** Parts of the stored configuration this build cannot serve (at most 50 listed); absent when all is served. */
  left_out?: LeftOutPart[];
  left_out_total?: number;
}

/** A part of the configuration that needs a module this build does not have. */
export interface LeftOutPart {
  path: string;
  what: string;
}
/** Answer of `POST /config/remove-unavailable`: `applied` is false for a dry run. */
export interface RemoveUnavailableResult {
  version: number;
  removed: LeftOutPart[];
  /** Routes that stay in their place and answer 503 (not deleted). */
  routes_answering_503?: string[];
  applied: boolean;
}

/** The parts of a gateway document the traffic tables read. */
export interface GatewayDoc {
  version?: number;
  revision?: string;
  listeners?: { name: string; address: string; protocol: string; http3?: unknown }[];
  certificates?: { name: string; hosts: string[]; default?: boolean }[];
  upstreams?: { id: string; tenant: string; targets: { address: string; weight?: number }[]; balancing?: string }[];
  routes?: {
    id: string;
    tenant: string;
    listeners: string[];
    hosts: string[];
    path_prefix?: string;
    path_exact?: boolean;
    path_regex?: string;
    priority?: number;
    methods?: string[];
    headers?: { name: string; value?: string }[];
    query?: { name: string; value?: string }[];
    action: { type: string; upstream?: string; status?: number; root?: string; [k: string]: unknown };
  }[];
  tcp_routes?: { id: string; tenant: string; listeners: string[]; sni?: string[]; upstream: string; tls?: { alpn?: string[] } }[];
  udp_routes?: { id: string; tenant: string; listeners: string[]; upstream: string; idle_timeout_seconds?: number }[];
  acme?: { certificates?: { name: string; hosts: string[]; challenge?: string }[]; [k: string]: unknown };
  /** The gateway's built-in error pages; omitted when `branding` is true (the default). */
  error_pages?: ErrorPageSettings;
  [k: string]: unknown;
}

export interface ErrorPageSettings {
  /** false: no Ployrix logo or "Served by Ployrix Gateway" link (white label). */
  branding?: boolean;
}

/** A route's `middlewares.errors` (crates/config `ErrorPages`). Empty fields are omitted. */
export interface ErrorPages {
  /** Codes ("404") or ranges ("500-599") within 400-599, replaced when `intercept_upstream` is on. */
  status?: string[];
  /** HTML by key: an exact code ("503") or a class ("4xx", "5xx"). */
  pages?: Record<string, string>;
  /** Absolute directory of `<key>.html` files, read when the configuration is applied. */
  dir?: string;
  intercept_upstream?: boolean;
}

export interface ConfigCurrent {
  version: number | null;
  document: GatewayDoc | null;
}
export interface VersionInfo {
  id: number;
  author: string;
  note: string;
  created_at: number;
  /** False with an `error`: the gateway refused this version and it never ran. */
  applied: boolean;
  error: string | null;
}
export interface Versions {
  current: number | null;
  versions: VersionInfo[];
}

export interface ApiToken {
  id: number;
  name: string;
  owner: string;
  scopes: Permission[];
  created_at: number;
  expires_at: number | null;
  last_used_at: number | null;
  revoked_at: number | null;
}

export interface EmailSettings {
  host: string;
  port: number;
  security: 'tls' | 'starttls' | 'none';
  username: string;
  password?: string;
  from: string;
}

export type AlertKind = 'gateway' | 'certificates' | 'targets' | 'nodes' | 'backups' | 'disk';
export interface Alert {
  id: number;
  kind: AlertKind;
  critical: boolean;
  title: string;
  detail: string;
  opened_at: number;
  ended_at: number | null;
}
export interface Alerts {
  open: Alert[];
  ended: Alert[];
  enabled: boolean;
  /** Somebody hears of a problem: email or a webhook is set up. */
  told: boolean;
}
export type WebhookFormat = 'json' | 'slack' | 'discord' | 'telegram';
export interface AlertSettings {
  enabled: boolean;
  /** Empty: every owner. */
  recipients: string[];
  muted: AlertKind[];
  webhook: { format: WebhookFormat; chat?: string; /** Write-only. */ url?: string } | null;
}
export interface AlertSettingsView {
  settings: AlertSettings;
  webhook_host: string | null;
  mail_configured: boolean;
  sent_to: string[];
  kinds: AlertKind[];
}
export interface AlertTest {
  mail: { sent_to?: string[]; error?: string } | null;
  webhook: { sent?: boolean; error?: string } | null;
}

export interface AuditEntry {
  id: number;
  at: number;
  actor: string;
  action: string;
  target: string;
  detail: unknown;
  ip: string;
}

export interface BackupInfo {
  name: string;
  created_at: number;
  bytes: number;
}
export interface BackupList {
  backups: BackupInfo[];
  interval_hours: number;
  keep: number;
}
export type BackupVerify =
  | { valid: true; summary: { users: number; owners: number; config_versions: number; audit_entries: number; schema_version: number } }
  | { valid: false; error: string };

export interface PasskeyInfo {
  id: number;
  name: string;
  created_at: number;
  last_used_at: number | null;
}

export interface PasskeyList {
  passkeys: PasskeyInfo[];
  /** Why passkeys cannot be used on this panel address, or null. */
  unavailable: string | null;
  max: number;
}

/** WebAuthn options as the server sends them (byte fields in base64url). */
export interface WebauthnOptions {
  publicKey: Record<string, unknown>;
}

/** Where the gateway discovers routes (the installer's record, changed through `PUT /system/sources`). */
export type RouteSources =
  | { kind: 'none' }
  | {
      kind: 'docker';
      endpoint: string;
      swarm?: boolean;
      network?: string | null;
      constraints?: string[];
      allow_hosts?: string[];
      tls_ca?: string | null;
      tls_cert?: string | null;
      tls_key?: string | null;
    }
  | { kind: 'consul' | 'nomad'; url: string; token_file?: string | null; tls_ca?: string | null };

export type HostStatus =
  | { state: 'running'; id: string; action: string; step: string; started_at: number }
  | { state: 'done'; id: string; action: string; ok: boolean; message: string; finished_at: number };

export interface LocalUpdate {
  state: 'downloading' | 'failed';
  version: string;
  message: string;
  at: number;
}

export interface SystemUnmanaged {
  managed: false;
  panel_version: string;
}
export interface SystemManaged {
  managed: true;
  panel_version: string;
  installed_version: string;
  update_source: { url: string } | null;
  sources: RouteSources;
  status: HostStatus | null;
  pending: boolean;
  local: LocalUpdate | null;
  can_manage: boolean;
}
export type SystemInfo = SystemUnmanaged | SystemManaged;

export interface UpdateCheck {
  installed: string;
  latest: string;
  newer: boolean;
  released: string | null;
  notes: string | null;
}
