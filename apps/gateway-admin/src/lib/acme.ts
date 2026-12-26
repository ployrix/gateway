// ACME settings and managed certificates: conversions between the document and the form, and
// the checks of the gateway's own validation (crates/config, `acme`). Secrets are never asked
// for: DNS credentials are file paths on the gateway's host.
import { isObject, merge, str, strs, type Item } from './gwconfig';
import { absolutePathProblem, hostProblem, isDnsName, splitList, socketProblem, uniqueIdProblem, type Errors } from './validation';

export const LETSENCRYPT = 'https://acme-v02.api.letsencrypt.org/directory';
export const LETSENCRYPT_STAGING = 'https://acme-staging-v02.api.letsencrypt.org/directory';

export const DIRECTORIES = [
  { id: 'letsencrypt', label: "Let's Encrypt (production)", url: LETSENCRYPT },
  { id: 'staging', label: "Let's Encrypt staging (test certificates, not trusted)", url: LETSENCRYPT_STAGING },
  { id: 'custom', label: 'Another CA (enter its directory URL)', url: '' },
] as const;
export type DirectoryChoice = (typeof DIRECTORIES)[number]['id'];

export const directoryChoice = (url: string): DirectoryChoice => (url === LETSENCRYPT ? 'letsencrypt' : url === LETSENCRYPT_STAGING ? 'staging' : 'custom');

export const DNS_PROVIDERS = [
  { value: 'cloudflare', label: 'Cloudflare', hint: 'API token with Zone:Read and DNS:Edit on the zones.' },
  { value: 'digitalocean', label: 'DigitalOcean', hint: 'Personal access token with domain read and write.' },
  { value: 'hetzner', label: 'Hetzner', hint: 'Project API token (read and write).' },
  { value: 'desec', label: 'deSEC', hint: 'API token.' },
  { value: 'gandi', label: 'Gandi', hint: 'Personal access token (manage domain technical configurations).' },
  { value: 'vultr', label: 'Vultr', hint: 'API key.' },
  { value: 'linode', label: 'Linode (Akamai)', hint: 'Token with Domains read and write. Zone changes take minutes: use a propagation check.' },
  { value: 'porkbun', label: 'Porkbun', hint: 'The file holds API_KEY:SECRET_API_KEY.' },
  { value: 'hostinger', label: 'Hostinger', hint: 'API token. Hostinger tokens carry all of their user\'s rights: make it as a user with access to this domain only, with an expiry.' },
  { value: 'route53', label: 'Amazon Route 53', hint: 'The file holds ACCESS_KEY_ID:SECRET_ACCESS_KEY.' },
  { value: 'rfc2136', label: 'Your own name server (RFC 2136)', hint: 'BIND, Knot, PowerDNS and others that take signed updates. The file holds the TSIG key as tsig-keygen writes it, or ALGORITHM:NAME:SECRET.' },
  { value: 'acme_dns', label: 'acme-dns (any provider, one CNAME per name)', hint: 'The file holds the JSON answer of POST /register, or an object of such answers by domain. Point _acme-challenge of each name to its fulldomain with a CNAME.' },
] as const;

// ---- contacts ------------------------------------------------------------------------------

export const emailToMailto = (e: string) => `mailto:${e.trim()}`;
export const mailtoToEmail = (m: string) => (m.startsWith('mailto:') ? m.slice(7) : m);

export function emailProblem(e: string): string | null {
  const at = e.indexOf('@');
  const local = e.slice(0, at);
  const domain = e.slice(at + 1);
  if (at < 1 || e.length > 254 || !isDnsName(domain) || !domain.includes('.')) return `'${e}' is not an email address (lower-case domain).`;
  if (/[^\x21-\x7e]|[,;<>"]/.test(e) || local === '') return `'${e}' has characters a contact cannot use.`;
  return null;
}

// ---- settings form -------------------------------------------------------------------------

export interface PropForm {
  enabled: boolean;
  resolvers: string;
  nameservers: string;
  port: string;
}
export interface AcmeForm {
  directory_choice: DirectoryChoice;
  directory_url: string;
  agree: boolean;
  contacts: string;
  storage_dir: string;
  ca_bundle: string;
  renew_before_days: string;
  dns: 'none' | 'provider' | 'hook';
  provider: { kind: string; api_token_file: string; zone_id: string; zone: string; server: string; api_url: string; propagation_seconds: string };
  hook: { endpoint: string; username: string; password_file: string; propagation_seconds: string };
  provider_check: PropForm;
  hook_check: PropForm;
}

const numStr = (v: unknown) => (typeof v === 'number' ? String(v) : '');
const optNum = (s: string): number | undefined => (s.trim() === '' ? undefined : Number(s));
const optStr = (s: string): string | undefined => (s.trim() === '' ? undefined : s.trim());
const optList = (s: string): string[] | undefined => {
  const l = splitList(s);
  return l.length ? l : undefined;
};
const obj = (v: unknown): Item | null => (isObject(v) ? v : null);

function propToForm(c: Item | null): PropForm {
  return { enabled: c !== null, resolvers: strs(c ?? {}, 'resolvers').join('\n'), nameservers: strs(c ?? {}, 'nameservers').join('\n'), port: numStr(c?.nameserver_port) };
}
function formToProp(orig: unknown, f: PropForm): Item | undefined {
  if (!f.enabled) return undefined;
  return merge(obj(orig), { resolvers: optList(f.resolvers), nameservers: optList(f.nameservers), nameserver_port: optNum(f.port) });
}

export function acmeToForm(a: Item | null): AcmeForm {
  const url = str(a ?? {}, 'directory_url') || LETSENCRYPT;
  const hook = obj(a?.dns_hook);
  const prov = obj(a?.dns_provider);
  return {
    directory_choice: directoryChoice(url),
    directory_url: url,
    agree: a?.agree_to_terms === true,
    contacts: strs(a ?? {}, 'contact').map(mailtoToEmail).join('\n'),
    storage_dir: str(a ?? {}, 'storage_dir'),
    ca_bundle: str(a ?? {}, 'ca_bundle'),
    renew_before_days: a ? numStr(a.renew_before_days) : '',
    dns: prov ? 'provider' : hook ? 'hook' : 'none',
    provider: { kind: str(prov ?? {}, 'provider') || 'cloudflare', api_token_file: str(prov ?? {}, 'api_token_file'), zone_id: str(prov ?? {}, 'zone_id'), zone: str(prov ?? {}, 'zone'), server: str(prov ?? {}, 'server'), api_url: str(prov ?? {}, 'api_url'), propagation_seconds: numStr(prov?.propagation_seconds) },
    hook: { endpoint: str(hook ?? {}, 'endpoint'), username: str(hook ?? {}, 'username'), password_file: str(hook ?? {}, 'password_file'), propagation_seconds: numStr(hook?.propagation_seconds) },
    provider_check: propToForm(obj(prov?.propagation_check)),
    hook_check: propToForm(obj(hook?.propagation_check)),
  };
}

export function formToAcme(original: Item | null, f: AcmeForm): Item {
  const url = f.directory_choice === 'custom' ? f.directory_url.trim() : (DIRECTORIES.find((d) => d.id === f.directory_choice)?.url ?? '');
  const prov = f.dns === 'provider' ? merge(obj(original?.dns_provider), { provider: f.provider.kind, api_token_file: f.provider.api_token_file.trim(), zone_id: f.provider.kind === 'cloudflare' ? optStr(f.provider.zone_id) : undefined, zone: f.provider.kind === 'acme_dns' ? undefined : optStr(f.provider.zone), server: f.provider.kind === 'rfc2136' ? optStr(f.provider.server) : undefined, api_url: f.provider.kind === 'rfc2136' ? undefined : optStr(f.provider.api_url), propagation_seconds: optNum(f.provider.propagation_seconds), propagation_check: formToProp(obj(original?.dns_provider)?.propagation_check, f.provider_check) }) : undefined;
  const hook = f.dns === 'hook' ? merge(obj(original?.dns_hook), { endpoint: f.hook.endpoint.trim(), username: f.hook.username.trim(), password_file: f.hook.password_file.trim(), propagation_seconds: optNum(f.hook.propagation_seconds), propagation_check: formToProp(obj(original?.dns_hook)?.propagation_check, f.hook_check) }) : undefined;
  return merge(original ?? { certificates: [] }, {
    directory_url: url,
    agree_to_terms: f.agree,
    contact: optList(f.contacts)?.map(emailToMailto),
    storage_dir: f.storage_dir.trim(),
    ca_bundle: optStr(f.ca_bundle),
    renew_before_days: optNum(f.renew_before_days),
    dns_hook: hook,
    dns_provider: prov,
  });
}

export type AcmeErrors = Errors<'directory_url' | 'agree' | 'contacts' | 'storage_dir' | 'ca_bundle' | 'renew' | 'token_file' | 'zone_id' | 'zone' | 'server' | 'api_url' | 'endpoint' | 'username' | 'password_file' | 'prop_seconds' | 'resolvers' | 'nameservers' | 'port'>;

function checkProp(e: AcmeErrors, seconds: string, c: PropForm) {
  const s = Number(seconds);
  if (seconds.trim() !== '' && !(Number.isInteger(s) && s >= 0 && s <= 600)) e.prop_seconds = 'Seconds, at most 600.';
  if (!c.enabled) return;
  if ((seconds.trim() === '' ? 10 : s) < 1 || (seconds.trim() === '' ? 10 : s) > 300) e.prop_seconds = 'With a propagation check: 1 to 300 seconds (the longest wait).';
  const lists = [['resolvers', splitList(c.resolvers)], ['nameservers', splitList(c.nameservers)]] as const;
  for (const [k, l] of lists) {
    if (l.length > 8) e[k] = 'At most 8.';
    const bad = l.map(socketProblem).find(Boolean);
    if (bad && !e[k]) e[k] = `${bad} (ip:port, for example 1.1.1.1:53)`;
  }
  const p = Number(c.port);
  if (c.port.trim() !== '' && !(Number.isInteger(p) && p >= 1 && p <= 65535)) e.port = 'A port from 1 to 65535.';
}

/** `host`, `host:port`, `address` or `[v6]:port`, as the gateway's `dns_server`. */
export function dnsServerProblem(s: string): string | null {
  const bad = 'A host name or address, with or without a port: ns1.example.com or 192.0.2.1:53.';
  if (!s) return 'Required: the name server that takes the updates.';
  if (!socketProblem(s) || !socketProblem(`${s}:53`) || !socketProblem(`[${s}]:53`)) return null;
  const [host = '', port, more] = s.split(':');
  const p = Number(port ?? 53);
  return more === undefined && isDnsName(host) && !/^[\d.]+$/.test(host) && port !== '' && Number.isInteger(p) && p >= 1 && p <= 65535 ? null : bad;
}

export function validateAcme(f: AcmeForm): AcmeErrors {
  const e: AcmeErrors = {};
  const url = f.directory_choice === 'custom' ? f.directory_url.trim() : (DIRECTORIES.find((d) => d.id === f.directory_choice)?.url ?? '');
  if (!url.startsWith('https://') || url.length > 2048 || /[^\x21-\x7e]/.test(url)) e.directory_url = 'Must be an https:// URL.';
  if (!f.agree) e.agree = "You must agree to the CA's terms of service.";
  const contacts = splitList(f.contacts);
  if (contacts.length > 4) e.contacts = 'At most 4 contacts.';
  else {
    const bad = contacts.map(emailProblem).find(Boolean);
    if (bad) e.contacts = bad;
  }
  const sd = absolutePathProblem(f.storage_dir.trim());
  if (sd) e.storage_dir = sd === 'Required.' ? 'Required: an absolute directory for the account key and certificates.' : sd;
  if (f.ca_bundle.trim() && absolutePathProblem(f.ca_bundle.trim())) e.ca_bundle = 'Must be an absolute path.';
  if (f.renew_before_days.trim() !== '') {
    const n = Number(f.renew_before_days);
    if (!Number.isInteger(n) || n < 1 || n > 60) e.renew = 'Between 1 and 60 days.';
  }
  if (f.dns === 'provider') {
    const p = f.provider;
    const tf = absolutePathProblem(p.api_token_file.trim());
    if (tf) e.token_file = tf === 'Required.' ? 'Required: the file that holds the API token.' : tf;
    if (p.kind === 'cloudflare' && p.zone_id.trim() && !/^[A-Za-z0-9]{1,64}$/.test(p.zone_id.trim())) e.zone_id = '1 to 64 letters and digits.';
    if (p.kind === 'rfc2136') e.server = dnsServerProblem(p.server.trim()) ?? undefined;
    const z = p.kind === 'acme_dns' ? '' : p.zone.trim();
    if (z && (z.length > 253 || z.split('.').length < 2 || !z.split('.').every((l) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l)))) e.zone = 'A lower-case domain such as example.com.';
    const u = p.kind === 'rfc2136' ? '' : p.api_url.trim();
    if (!u && p.kind === 'acme_dns') e.api_url = 'Required: the address of your acme-dns server.';
    if (u) {
      const loop = /^http:\/\/(127\.0\.0\.1|localhost|\[::1\])([:/]|$)/.test(u);
      if (!(loop || (u.startsWith('https://') && u.length > 8)) || /[?#@]/.test(u) || /[^\x21-\x7e]/.test(u)) e.api_url = 'https:// URL without credentials, query or fragment (http:// only to a loopback address).';
    }
    checkProp(e, p.propagation_seconds, f.provider_check);
  } else if (f.dns === 'hook') {
    const h = f.hook;
    const ep = h.endpoint.trim();
    const rest = ep.startsWith('https://') ? ep.slice(8) : ep.startsWith('http://') ? ep.slice(7) : null;
    const authority = rest === null ? '' : (rest.split('/')[0] ?? '');
    if (rest === null || !authority || authority.includes('@') || /[?#]/.test(ep) || /[^\x21-\x7e]/.test(ep) || ep.length > 2048) e.endpoint = 'An http:// or https:// URL without credentials, query or fragment.';
    if (!h.username.trim() || h.username.trim().length > 64 || /[^\x21-\x7e]|:/.test(h.username.trim())) e.username = '1 to 64 printable characters without a colon.';
    const pf = absolutePathProblem(h.password_file.trim());
    if (pf) e.password_file = pf === 'Required.' ? 'Required: the file that holds the password.' : pf;
    checkProp(e, h.propagation_seconds, f.hook_check);
  }
  return e;
}

// ---- managed certificates ------------------------------------------------------------------

export type AcmeChallenge = 'http-01' | 'tls-alpn-01' | 'dns-01';
export interface AcmeCertForm {
  name: string;
  hosts: string[];
  challenge: AcmeChallenge;
}
export type AcmeCertErrors = Errors<'name' | 'hosts' | 'challenge'>;

export function validateAcmeCert(f: AcmeCertForm, ctx: { otherNames: string[]; fileNames: string[]; fileHosts: string[]; otherHosts: string[]; dnsConfigured: boolean; hasHttpListener: boolean; hasTlsListener: boolean; hasPeers: boolean }): AcmeCertErrors {
  const e: AcmeCertErrors = {};
  e.name = uniqueIdProblem(f.name, [...ctx.otherNames, ...ctx.fileNames], 'certificate') ?? undefined;
  if (f.hosts.length === 0 || f.hosts.length > 100) e.hosts = 'List 1 to 100 hosts.';
  else {
    for (const h of f.hosts) {
      const wild = h.startsWith('*.');
      const bare = f.challenge === 'dns-01' && wild ? h.slice(2) : h;
      if (!isDnsName(bare) || bare.startsWith('*') || /^[\d.]+$/.test(bare) || hostProblem(bare, false)) {
        e.hosts = wild && f.challenge !== 'dns-01' ? `'${h}': wildcards need the dns-01 challenge.` : `'${h}' must be a DNS name (wildcards only with dns-01).`;
        break;
      }
      if (ctx.fileHosts.includes(h) || ctx.otherHosts.includes(h)) {
        e.hosts = `'${h}' is served by another certificate.`;
        break;
      }
    }
    const dup = f.hosts.find((h, i) => f.hosts.indexOf(h) !== i);
    if (!e.hosts && dup) e.hosts = `'${dup}' is listed twice.`;
  }
  if (f.challenge === 'dns-01' && !ctx.dnsConfigured) e.challenge = 'dns-01 needs a DNS provider or hook in the ACME settings.';
  if (f.challenge === 'http-01' && !ctx.hasHttpListener) e.challenge = 'http-01 needs an http listener reachable on port 80.';
  if (f.challenge === 'tls-alpn-01') {
    if (!ctx.hasTlsListener) e.challenge = 'tls-alpn-01 needs an https listener reachable on port 443.';
    else if (ctx.hasPeers) e.challenge = 'With several nodes use http-01 or dns-01: nodes pass on only http-01.';
  }
  return e;
}

const CHALLENGES: AcmeChallenge[] = ['http-01', 'tls-alpn-01', 'dns-01'];
/** `usual`: the challenge a new certificate starts with. */
export const acmeCertToForm = (i: Item | null, usual: AcmeChallenge = 'http-01'): AcmeCertForm => ({
  name: str(i ?? {}, 'name'),
  hosts: strs(i ?? {}, 'hosts'),
  challenge: i ? (CHALLENGES.find((c) => c === str(i, 'challenge')) ?? 'http-01') : usual,
});
export const formToAcmeCert = (original: Item | null, f: AcmeCertForm): Item => merge(original, { name: f.name, hosts: [...f.hosts], challenge: f.challenge });

/** One line for the "how DNS-01 is done" fact. */
export function dnsSummary(a: Item): string {
  const p = obj(a.dns_provider);
  if (p) return `Provider ${DNS_PROVIDERS.find((d) => d.value === str(p, 'provider'))?.label ?? str(p, 'provider')}`;
  const h = obj(a.dns_hook);
  return h ? `Hook ${str(h, 'endpoint')}` : 'Not set up (no wildcards)';
}
