<script lang="ts">
  import ComboInput from '../../components/ComboInput.svelte';
  import Field from '../../components/Field.svelte';
  import ErrorPagesFields from './ErrorPagesFields.svelte';
  import PathListInput from '../../components/PathListInput.svelte';
  import RowsEditor from '../../components/RowsEditor.svelte';
  import { api } from '../../lib/api';
  import { COUNTRY_NAMES, countryProblem, MAX_COUNTRIES, normalizeCode, suggestCountries } from '../../lib/countries';
  import { BROWSER_TTL, FORWARD_AUTH_PRESETS, lifetimeText, REDIRECT_STATUSES, warmPathProblem, type MiddlewareForm } from '../../lib/middleware';
  import { SECURITY_PROFILE_TEXT, SECURITY_PROFILES } from '../../lib/securityHeaders';
  import { splitList } from '../../lib/validation';

  // The middlewares of a route. A basic-auth password is kept here only until Save, when the
  // server turns it into a hash; users that already have one show "password set".
  let {
    f = $bindable(),
    errors,
    redirectRoute = false,
    tenant = '',
    hosts = [],
    apiKind = 'none',
    defaultSecurity = '',
    upstreams = [],
  }: { f: MiddlewareForm; errors: Record<string, string>; redirectRoute?: boolean; tenant?: string; hosts?: string[]; apiKind?: string; defaultSecurity?: string; upstreams?: { id: string; tenant: string }[] } = $props();

  const shHint = $derived(
    f.sh_profile === ''
      ? `The document's default applies (${defaultSecurity === '' ? 'none' : defaultSecurity}).`
      : `${SECURITY_PROFILE_TEXT[f.sh_profile].hint} Headers the upstream or the response headers above already set are kept.`,
  );

  // What a rate limit may count by depends on the route's API authentication (the gateway's rules).
  const rateKeys = $derived([
    { id: 'ip', label: 'Client address' },
    ...(apiKind !== 'none' ? [{ id: 'consumer', label: 'Consumer' }] : []),
    ...(apiKind === 'api_key' ? [{ id: 'api_key', label: 'API key' }] : []),
    ...(apiKind !== 'none' && apiKind !== 'api_key' ? [{ id: 'subject', label: 'Token subject' }] : []),
  ]);

  // Suggestions for the warm-up paths: the pages the gateway has cached for the route's first exact
  // host (nothing for a route that is not running yet or when the call fails; "/" is always offered).
  const WARM_SUGGESTIONS = ['/'];
  const SITEMAPS = ['/wp-sitemap.xml', '/sitemap.xml', '/sitemap_index.xml', '/sitemap-index.xml'];
  const warmHost = $derived(hosts.map((h) => h.trim().toLowerCase()).find((h) => /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(h)));
  const warmList = $derived(splitList(f.c_warm_paths));
  // The chips show the reason of an invalid path themselves.
  const warmError = $derived(warmList.some((p) => warmPathProblem(p) !== null) ? '' : errors.c_warm_paths);

  // What the TTL field means right now, for its hint.
  const bcTtl = $derived(f.bc_ttl.trim() === '' ? BROWSER_TTL : Number(f.bc_ttl));
  const bcHint = $derived(errors.bc_ttl || !Number.isInteger(bcTtl) ? 'Seconds; empty: 2592000 (30 days).' : `Seconds; ${f.bc_ttl.trim() === '' ? 'empty: ' : ''}unversioned assets ${bcTtl === 0 ? 'are left alone' : `are kept ${lifetimeText(bcTtl)}`}. Versioned ones (a hash in the name${f.bc_mode === 'wordpress' ? ' or ?ver=' : ''}) are kept a year.`);

  const coAllow = $derived(splitList(f.co_allow));
  const coDeny = $derived(splitList(f.co_deny));
  // The chips show the reason of an invalid code themselves.
  const coAllowError = $derived(coAllow.some((c) => countryProblem(c) !== null) ? '' : errors.co_allow);
  const coDenyError = $derived(coDeny.some((c) => countryProblem(c) !== null) ? '' : errors.co_deny);
  const setCodes = (set: (v: string) => void) => (l: string[]) => set([...new Set(l.map(normalizeCode))].join('\n'));

  // The sign-in service is an upstream of the route's own tenant.
  const authUpstreams = $derived(upstreams.filter((u) => u.tenant === tenant.trim()).map((u) => u.id));

  async function cachedPaths(typed: string): Promise<string[]> {
    const t = tenant.trim();
    if (!t || !warmHost || (typed !== '' && !typed.startsWith('/'))) return [];
    return (await api.cachePaths(t, warmHost, typed === '' ? '/' : typed)).paths;
  }
</script>

{#if redirectRoute}
  <p class="rounded-lg border border-line bg-sunken px-3 py-2.5 text-muted">A route that redirects to HTTPS cannot have middlewares. Change its action on the General tab first.</p>
  {#if errors.redirect}<p class="field-error" role="alert">{errors.redirect}</p>{/if}
{/if}
<div class="flex flex-col gap-5">
  <Field id="mw-ips" label="IP allow list" error={errors.ips} hint="One address or CIDR range per line (10.0.0.0/8, 2001:db8::1). Other clients get 403. Empty: everyone.">
    <textarea id="mw-ips" class="input mono h-20" bind:value={f.ips} spellcheck="false" autocapitalize="off" aria-invalid={!!errors.ips}></textarea>
  </Field>

  <Field id="mw-deny" label="IP deny list" error={errors.deny} hint="One address or CIDR range per line. These clients get 403, even if the allow list has them.">
    <textarea id="mw-deny" class="input mono h-20" bind:value={f.deny} spellcheck="false" autocapitalize="off" aria-invalid={!!errors.deny}></textarea>
  </Field>

  <section class="flex flex-col gap-2.5" aria-label="Countries">
    <label class="flex items-center gap-2 font-medium"><input type="checkbox" bind:checked={f.co_on} /> Filter by country</label>
    {#if f.co_on}
      {#if errors.co_on}<p class="field-error" role="alert">{errors.co_on}</p>{/if}
      <div class="flex flex-wrap gap-x-5 gap-y-1" role="radiogroup" aria-label="Country filter mode">
        <label class="flex items-center gap-2"><input type="radio" name="mw-co-mode" value="allow" bind:group={f.co_mode} /> Allow only these countries</label>
        <label class="flex items-center gap-2"><input type="radio" name="mw-co-mode" value="deny" bind:group={f.co_mode} /> Block these countries</label>
      </div>
      {#if f.co_mode === 'allow'}
        <Field id="mw-co-allow" label="Allowed countries" error={coAllowError} hint="Type a country name or code and press Enter. Visitors from other countries get 403.">
          <PathListInput id="mw-co-allow" label="Allowed countries" value={coAllow} onchange={setCodes((v) => (f.co_allow = v))} validate={countryProblem} filter={suggestCountries} names={COUNTRY_NAMES} max={MAX_COUNTRIES} placeholder="Italy, TR, ..." />
        </Field>
      {/if}
      <Field id="mw-co-deny" label={f.co_mode === 'allow' ? 'Always blocked (optional)' : 'Blocked countries'} error={coDenyError} hint={f.co_mode === 'allow' ? 'Blocked even if listed above.' : 'Visitors from these countries get 403; everyone else is let in.'}>
        <PathListInput id="mw-co-deny" label="Blocked countries" value={coDeny} onchange={setCodes((v) => (f.co_deny = v))} validate={countryProblem} filter={suggestCountries} names={COUNTRY_NAMES} max={MAX_COUNTRIES} placeholder="India, RU, ..." />
      </Field>
      <Field id="mw-co-unknown" label="Addresses without a country" hint="Private, loopback and unlisted addresses. Default: blocked when only some countries are allowed, let in otherwise.">
        <select id="mw-co-unknown" class="input" bind:value={f.co_unknown}>
          <option value="">Default ({f.co_mode === 'allow' ? 'block' : 'allow'})</option>
          <option value="allow">Allow</option>
          <option value="deny">Block</option>
        </select>
      </Field>
      <p class="text-xs text-muted">The gateway needs a country database: turn on automatic updates under Settings, "Country and network databases". The country comes from the client address (behind a trusted proxy, the address it forwards), so it is only as exact as that database.</p>
    {/if}
  </section>

  <section class="flex flex-col gap-2.5" aria-label="Networks">
    <label class="flex items-center gap-2 font-medium"><input type="checkbox" bind:checked={f.as_on} /> Filter by network operator</label>
    {#if f.as_on}
      {#if errors.as_on}<p class="field-error" role="alert">{errors.as_on}</p>{/if}
      <div class="flex flex-wrap gap-x-5 gap-y-1" role="radiogroup" aria-label="Network filter mode">
        <label class="flex items-center gap-2"><input type="radio" name="mw-as-mode" value="allow" bind:group={f.as_mode} /> Allow only these networks</label>
        <label class="flex items-center gap-2"><input type="radio" name="mw-as-mode" value="deny" bind:group={f.as_mode} /> Block these networks</label>
      </div>
      {#if f.as_mode === 'allow'}
        <Field id="mw-as-allow" label="Allowed networks" error={errors.as_allow} hint="AS numbers, one per line. Visitors from other networks get 403.">
          <textarea id="mw-as-allow" class="input mono h-20" bind:value={f.as_allow} spellcheck="false" autocapitalize="off" aria-invalid={!!errors.as_allow} placeholder="AS64496"></textarea>
        </Field>
      {/if}
      <Field id="mw-as-deny" label={f.as_mode === 'allow' ? 'Always blocked (optional)' : 'Blocked networks'} error={errors.as_deny} hint="AS numbers, one per line: every address of a provider or hosting company.">
        <textarea id="mw-as-deny" class="input mono h-20" bind:value={f.as_deny} spellcheck="false" autocapitalize="off" aria-invalid={!!errors.as_deny} placeholder="AS64496"></textarea>
      </Field>
      <Field id="mw-as-unknown" label="Addresses of no known network" hint="Private, loopback and unlisted addresses. Default: blocked when only some networks are allowed, let in otherwise.">
        <select id="mw-as-unknown" class="input" bind:value={f.as_unknown}>
          <option value="">Default ({f.as_mode === 'allow' ? 'block' : 'allow'})</option>
          <option value="allow">Allow</option>
          <option value="deny">Block</option>
        </select>
      </Field>
      <p class="text-xs text-muted">Needs the network database: turn on automatic updates under Settings, "Country and network databases". To block a network on every site, use "Blocked visitors" there.</p>
    {/if}
  </section>

  <section class="flex flex-col gap-2.5" aria-label="Rate limit">
    <label class="flex items-center gap-2 font-medium"><input type="checkbox" bind:checked={f.rl_on} /> Rate limit</label>
    {#if f.rl_on}
      <div class="grid gap-3.5 sm:grid-cols-3">
        <Field id="mw-rl-avg" label="Requests per period" error={errors.rl_average}><input id="mw-rl-avg" class="input mono" inputmode="numeric" bind:value={f.rl_average} autocomplete="off" aria-invalid={!!errors.rl_average} /></Field>
        <Field id="mw-rl-burst" label="Burst" error={errors.rl_burst} hint="Largest short spike."><input id="mw-rl-burst" class="input mono" inputmode="numeric" bind:value={f.rl_burst} autocomplete="off" aria-invalid={!!errors.rl_burst} /></Field>
        <Field id="mw-rl-per" label="Period (seconds)" error={errors.rl_period} hint="Empty: 1."><input id="mw-rl-per" class="input mono" inputmode="numeric" bind:value={f.rl_period} autocomplete="off" aria-invalid={!!errors.rl_period} /></Field>
      </div>
      <Field id="mw-rl-key" label="Count by" error={errors.rl_key} hint={apiKind === 'none' ? 'Routes with API authentication can also count per consumer, key or token subject.' : 'Consumer, key and subject are counted after authentication; requests without that identity are not limited by it.'}>
        <select id="mw-rl-key" class="input sm:max-w-xs" bind:value={f.rl_key} aria-invalid={!!errors.rl_key}>
          {#each rateKeys as k (k.id)}<option value={k.id}>{k.label}</option>{/each}
          {#if !rateKeys.some((k) => k.id === f.rl_key)}<option value={f.rl_key}>{f.rl_key} (not allowed here)</option>{/if}
        </select>
      </Field>
      <p class="text-xs text-muted">Token bucket: excess requests get 429.</p>
    {/if}
  </section>

  <section class="flex flex-col gap-2.5" aria-label="Redirect">
    <label class="flex items-center gap-2 font-medium"><input type="checkbox" bind:checked={f.redirect_on} /> Redirect everything to another origin</label>
    {#if f.redirect_on}
      <Field id="mw-rd-to" label="Redirect to" error={errors.redirect_to} hint="https://host[:port], no path. &#123;host&#125; stands for the host the visitor asked for."><input id="mw-rd-to" class="input mono" bind:value={f.redirect_to} autocomplete="off" aria-invalid={!!errors.redirect_to} /></Field>
      <Field id="mw-rd-status" label="Status" hint="301 and 308 are permanent, 302 and 307 temporary; 307 and 308 keep the method and body.">
        <select id="mw-rd-status" class="input sm:max-w-xs" bind:value={f.redirect_status}>
          {#each REDIRECT_STATUSES as s (s)}<option value={s}>{s}</option>{/each}
        </select>
      </Field>
      <div class="grid gap-2.5 sm:grid-cols-2">
        <Field id="mw-rd-kind" label="Path" hint="The query is always kept.">
          <select id="mw-rd-kind" class="input" bind:value={f.redirect_path_kind}>
            <option value="">Keep the path</option>
            <option value="replace">Always this path</option>
            <option value="replace_prefix">Replace the route's path prefix</option>
            <option value="replace_regex">Replace what an expression finds</option>
          </select>
        </Field>
        {#if f.redirect_path_kind === 'replace_regex'}
          <Field id="mw-rd-regex" label="Expression" error={errors.redirect_regex} hint="Paths without it are not redirected."><input id="mw-rd-regex" class="input mono" bind:value={f.redirect_regex} placeholder="^/blog/([0-9]+)/" autocomplete="off" spellcheck="false" aria-invalid={!!errors.redirect_regex} /></Field>
          <Field id="mw-rd-path" label="Replace with" error={errors.redirect_path} hint="$1 is the first part in brackets."><input id="mw-rd-path" class="input mono" bind:value={f.redirect_path} placeholder="/posts/$1/" autocomplete="off" aria-invalid={!!errors.redirect_path} /></Field>
        {:else if f.redirect_path_kind}
          <Field id="mw-rd-path" label="New path" error={errors.redirect_path}><input id="mw-rd-path" class="input mono" bind:value={f.redirect_path} placeholder="/new" autocomplete="off" aria-invalid={!!errors.redirect_path} /></Field>
        {/if}
      </div>
    {/if}
  </section>

  <fieldset class="m-0 min-w-0 border-0 p-0">
    <legend class="label">Basic authentication</legend>
    {#if f.users.length}
      <div class="flex flex-col gap-2">
        {#each f.users as u, i (i)}
          <div class="grid grid-cols-[1fr_1fr_auto] items-start gap-2">
            <input class="input mono" aria-label="User {i + 1} name" placeholder="Username" bind:value={u.username} autocomplete="off" autocapitalize="off" spellcheck="false" aria-invalid={!!errors[`user.${i}`]} />
            <input class="input" type="password" aria-label="User {i + 1} password" placeholder={u.hash ? 'Password set (type to replace)' : 'New password'} bind:value={u.password} autocomplete="new-password" aria-invalid={!!errors[`user.${i}`]} />
            <button type="button" class="btn btn-sm" aria-label="Remove user {i + 1}" onclick={() => (f.users = f.users.filter((_, j) => j !== i))}>Remove</button>
            {#if errors[`user.${i}`]}<p class="field-error col-span-3 mt-0">{errors[`user.${i}`]}</p>{/if}
          </div>
        {/each}
      </div>
    {/if}
    {#if errors.users}<p class="field-error" role="alert">{errors.users}</p>{/if}
    <button type="button" class="btn btn-sm mt-2" onclick={() => (f.users = [...f.users, { username: '', hash: '', password: '' }])}>Add user</button>
    <p class="field-hint">The server hashes a new password (bcrypt) when you save; the draft keeps only the hash.</p>
  </fieldset>

  <section class="flex flex-col gap-2.5" aria-label="Client certificate">
    <label class="flex items-center gap-2 font-medium"><input type="checkbox" bind:checked={f.cc_on} /> Let in only clients with a certificate (mutual TLS)</label>
    {#if f.cc_on}
      <Field id="mw-cc-ca" label="Certificate authority (PEM)" error={errors.cc_ca} hint="The certificate that signed your clients' certificates; several may follow each other. Never a private key.">
        <textarea id="mw-cc-ca" class="input mono h-28" bind:value={f.cc_ca} placeholder="-----BEGIN CERTIFICATE-----" spellcheck="false" autocapitalize="off" aria-invalid={!!errors.cc_ca}></textarea>
      </Field>
      <Field id="mw-cc-allow" label="Only these certificates" error={errors.cc_allow} hint="One per line: a common or alternative name, or sha256: and the fingerprint. Empty: every certificate of the authority.">
        <textarea id="mw-cc-allow" class="input mono h-20" bind:value={f.cc_allow} spellcheck="false" autocapitalize="off" aria-invalid={!!errors.cc_allow}></textarea>
      </Field>
      <Field id="mw-cc-deny" label="Never these certificates" error={errors.cc_deny} hint="Same form. Wins over the list above: enter a lost device here and it is shut out at once.">
        <textarea id="mw-cc-deny" class="input mono h-20" bind:value={f.cc_deny} spellcheck="false" autocapitalize="off" aria-invalid={!!errors.cc_deny}></textarea>
      </Field>
      <Field id="mw-cc-crl" label="Revocation list (PEM)" error={errors.cc_crl} hint="Optional. The authority's current list; with it, only certificates the list covers get in. Paste a new one when the authority issues it.">
        <textarea id="mw-cc-crl" class="input mono h-20" bind:value={f.cc_crl} placeholder="-----BEGIN X509 CRL-----" spellcheck="false" autocapitalize="off" aria-invalid={!!errors.cc_crl}></textarea>
      </Field>
      <div class="grid gap-3.5 sm:grid-cols-2">
        <Field id="mw-cc-name" label="Header with the name" error={errors.cc_name} hint="Optional, such as X-Client-Name. Percent-encoded."><input id="mw-cc-name" class="input mono" bind:value={f.cc_name} autocomplete="off" spellcheck="false" aria-invalid={!!errors.cc_name} /></Field>
        <Field id="mw-cc-print" label="Header with the fingerprint" error={errors.cc_print} hint="Optional, such as X-Client-Fingerprint."><input id="mw-cc-print" class="input mono" bind:value={f.cc_print} autocomplete="off" spellcheck="false" aria-invalid={!!errors.cc_print} /></Field>
      </div>
      <p class="text-xs text-muted">Needs HTTPS listeners without HTTP/3. Clients without a valid certificate get 403. Revocation lists are not read: to shut out one certificate, name the others above.</p>
    {/if}
  </section>

  <section class="flex flex-col gap-2.5" aria-label="Forward auth">
    <label class="flex items-center gap-2 font-medium"><input type="checkbox" bind:checked={f.fa_on} /> Ask a sign-in service about every request (forward auth)</label>
    {#if f.fa_on}
      {#if errors.fa_on}<p class="field-error" role="alert">{errors.fa_on}</p>{/if}
      <div class="flex flex-wrap items-center gap-2">
        <span class="text-xs text-muted">Fill in for</span>
        {#each FORWARD_AUTH_PRESETS as p (p.id)}
          <button type="button" class="btn btn-sm" onclick={() => { f.fa_path = p.path; f.fa_headers = p.headers.join('\n'); }}>{p.label}</button>
        {/each}
      </div>
      <div class="grid gap-3.5 sm:grid-cols-2">
        <Field id="mw-fa-up" label="Service (upstream)" error={errors.fa_upstream} hint="An upstream of this route's tenant.">
          <select id="mw-fa-up" class="input" bind:value={f.fa_upstream} aria-invalid={!!errors.fa_upstream}>
            <option value="">Choose an upstream</option>
            {#each authUpstreams as u (u)}<option value={u}>{u}</option>{/each}
            {#if f.fa_upstream && !authUpstreams.includes(f.fa_upstream)}<option value={f.fa_upstream}>{f.fa_upstream} (not available)</option>{/if}
          </select>
        </Field>
        <Field id="mw-fa-path" label="Path asked" error={errors.fa_path}><input id="mw-fa-path" class="input mono" bind:value={f.fa_path} autocomplete="off" spellcheck="false" aria-invalid={!!errors.fa_path} /></Field>
        <Field id="mw-fa-timeout" label="Timeout (ms)" error={errors.fa_timeout} hint="Empty: 5000."><input id="mw-fa-timeout" class="input mono" inputmode="numeric" bind:value={f.fa_timeout} autocomplete="off" aria-invalid={!!errors.fa_timeout} /></Field>
        <Field id="mw-fa-max" label="Questions at once" error={errors.fa_max} hint="Empty: 256. Requests over it get 503."><input id="mw-fa-max" class="input mono" inputmode="numeric" bind:value={f.fa_max} autocomplete="off" aria-invalid={!!errors.fa_max} /></Field>
      </div>
      <Field id="mw-fa-headers" label="Headers taken from its answer" error={errors.fa_headers} hint="One per line. They are set on the request to the application; a visitor's own copies are always removed.">
        <textarea id="mw-fa-headers" class="input mono h-24" bind:value={f.fa_headers} spellcheck="false" autocapitalize="off" aria-invalid={!!errors.fa_headers}></textarea>
      </Field>
      <p class="text-xs text-muted">Only a 2xx answer lets a request on. A redirect or 4xx goes to the visitor; if the service cannot be asked, the request is refused. The service's own login page needs a route without forward auth.</p>
    {/if}
  </section>

  <RowsEditor bind:rows={f.request_headers} errors={errors} prefix="req" legend="Request headers" hint="Set on the request sent upstream. An empty value removes the header, + before the name adds a value. Host is the name the application is asked for." />
  <RowsEditor bind:rows={f.response_headers} errors={errors} prefix="res" legend="Response headers" hint="Set on the response sent to the client. An empty value removes the header, + before the name adds a value (+Set-Cookie)." />

  <section class="flex flex-col gap-2.5" aria-label="CORS">
    <label class="flex items-center gap-2 font-medium"><input type="checkbox" bind:checked={f.cors_on} /> Let scripts of other websites read this route (CORS)</label>
    {#if f.cors_on}
      {#if errors.cors_on}<p class="field-error" role="alert">{errors.cors_on}</p>{/if}
      <Field id="mw-cors-origins" label="Allowed websites" error={errors.cors_origins} hint="One origin per line: https://app.example.com, or https://*.example.com for every subdomain. * alone: any website.">
        <textarea id="mw-cors-origins" class="input mono h-20" bind:value={f.cors_origins} spellcheck="false" autocapitalize="off" aria-invalid={!!errors.cors_origins}></textarea>
      </Field>
      <div>
        <label class="flex items-center gap-2"><input type="checkbox" bind:checked={f.cors_credentials} /> Allow cookies and other credentials</label>
        <p class="field-hint">Scripts of the websites above can then act as the signed-in visitor.</p>
      </div>
      <div class="grid gap-3.5 sm:grid-cols-2">
        <Field id="mw-cors-methods" label="Methods" error={errors.cors_methods} hint="One per line.">
          <textarea id="mw-cors-methods" class="input mono h-20" bind:value={f.cors_methods} spellcheck="false" autocapitalize="off" aria-invalid={!!errors.cors_methods}></textarea>
        </Field>
        <Field id="mw-cors-headers" label="Request headers" error={errors.cors_headers} hint="One per line, such as Content-Type or Authorization.">
          <textarea id="mw-cors-headers" class="input mono h-20" bind:value={f.cors_headers} spellcheck="false" autocapitalize="off" aria-invalid={!!errors.cors_headers}></textarea>
        </Field>
        <Field id="mw-cors-expose" label="Readable response headers" error={errors.cors_expose} hint="Besides the basic ones. One per line.">
          <textarea id="mw-cors-expose" class="input mono h-20" bind:value={f.cors_expose} spellcheck="false" autocapitalize="off" aria-invalid={!!errors.cors_expose}></textarea>
        </Field>
        <Field id="mw-cors-age" label="Browsers remember this for (s)" error={errors.cors_max_age} hint="Empty: 600."><input id="mw-cors-age" class="input mono" inputmode="numeric" bind:value={f.cors_max_age} autocomplete="off" aria-invalid={!!errors.cors_max_age} /></Field>
      </div>
      <p class="text-xs text-muted">The gateway answers the browser's preflight request itself and replaces the application's own CORS headers. CORS is no protection: requests from other websites still reach the application.</p>
    {/if}
  </section>

  <Field id="mw-sh" label="Security headers" error={errors.security_headers} hint={shHint}>
    <select id="mw-sh" class="input sm:max-w-md" bind:value={f.sh_profile}>
      <option value="">From the document's default</option>
      {#each SECURITY_PROFILES as p (p)}<option value={p}>{SECURITY_PROFILE_TEXT[p].label}</option>{/each}
    </select>
  </Field>

  <div>
    <label class="flex items-center gap-2 font-medium"><input type="checkbox" bind:checked={f.compress} /> Compress text responses (Zstandard, Brotli or gzip)</label>
    <p class="field-hint">Off by default: a page that reflects input next to a secret can leak the secret through its compressed size (BREACH).</p>
    {#if errors.compress}<p class="field-error" role="alert">{errors.compress}</p>{/if}
  </div>

  <section class="flex flex-col gap-2.5" aria-label="Cache">
    <label class="flex items-center gap-2 font-medium"><input type="checkbox" bind:checked={f.cache_on} /> Cache responses</label>
    {#if f.cache_on}
      {#if errors.cache}<p class="field-error" role="alert">{errors.cache}</p>{/if}
      <Field id="mw-c-preset" label="Preset" hint="Bypass rules for an application, added to the lists below.">
        <select id="mw-c-preset" class="input" bind:value={f.cache_preset} onchange={(e) => { f.c_soft = f.c_warm = e.currentTarget.value !== ""; }}>
          <option value="">None</option>
          <option value="wordpress">WordPress (logged-in users, previews, admin, login, REST, cron)</option>
          <option value="woocommerce">WooCommerce (WordPress plus carts, checkout, accounts)</option>
        </select>
      </Field>
      <div class="grid gap-3.5 sm:grid-cols-2">
        <Field id="mw-c-def" label="Default freshness (s)" error={errors.c_default} hint="For responses that state none. 0: not stored."><input id="mw-c-def" class="input mono" inputmode="numeric" bind:value={f.c_default} autocomplete="off" aria-invalid={!!errors.c_default} /></Field>
        <Field id="mw-c-max" label="Longest freshness (s)" error={errors.c_max} hint="Empty: 86400."><input id="mw-c-max" class="input mono" inputmode="numeric" bind:value={f.c_max} autocomplete="off" aria-invalid={!!errors.c_max} /></Field>
        <Field id="mw-c-swr" label="Serve stale while refreshing (s)" error={errors.c_swr}><input id="mw-c-swr" class="input mono" inputmode="numeric" bind:value={f.c_swr} autocomplete="off" aria-invalid={!!errors.c_swr} /></Field>
        <Field id="mw-c-sie" label="Serve stale on upstream error (s)" error={errors.c_sie}><input id="mw-c-sie" class="input mono" inputmode="numeric" bind:value={f.c_sie} autocomplete="off" aria-invalid={!!errors.c_sie} /></Field>
      </div>
      <Field id="mw-c-cookies" label="Bypass cookies" error={errors.c_cookies} hint="Requests with a cookie starting with one of these names skip the cache. Empty without a preset: any cookie does."><textarea id="mw-c-cookies" class="input mono h-16" bind:value={f.c_cookies} spellcheck="false" autocapitalize="off" aria-invalid={!!errors.c_cookies}></textarea></Field>
      <Field id="mw-c-paths" label="Bypass paths" error={errors.c_paths} hint="Path prefixes, one per line."><textarea id="mw-c-paths" class="input mono h-16" bind:value={f.c_paths} spellcheck="false" autocapitalize="off" aria-invalid={!!errors.c_paths}></textarea></Field>
      <Field id="mw-c-query" label="Bypass query parameters" error={errors.c_query} hint="Names, one per line."><textarea id="mw-c-query" class="input mono h-16" bind:value={f.c_query} spellcheck="false" autocapitalize="off" aria-invalid={!!errors.c_query}></textarea></Field>
      <Field id="mw-c-ignore" label="Ignored query parameters" error={errors.c_ignore} hint="Left out of the cache key, so links with tracking parameters share one entry; the upstream still receives them. Names, one per line; a trailing * matches a prefix (utm_*). The WordPress and WooCommerce presets already ignore utm_*, fbclid, gclid and the other usual tracking parameters."><textarea id="mw-c-ignore" class="input mono h-16" bind:value={f.c_ignore} spellcheck="false" autocapitalize="off" aria-invalid={!!errors.c_ignore}></textarea></Field>
      <label class="flex items-center gap-2"><input type="checkbox" bind:checked={f.c_device} /> Keep separate copies for mobile and desktop visitors (from the User-Agent)</label>
      <div>
        <label class="flex items-center gap-2"><input type="checkbox" bind:checked={f.c_private} /> Cache logged-in pages per visitor</label>
        <p class="field-hint">Pages of visitors with a bypass cookie (logged-in users): memory only, one copy per visitor (keyed by all their cookies), up to 32 each, and only for responses with <span class="mono">X-Ployrix-Cache-Control: private, max-age=N</span>. Never for the bypass paths. The header is never sent to clients.</p>
      </div>
      {#if f.c_private}
        <Field id="mw-c-private-ttl" label="Longest private freshness (s)" error={errors.c_private_ttl} hint="Empty: 600. At most 3600."><input id="mw-c-private-ttl" class="input mono" inputmode="numeric" bind:value={f.c_private_ttl} autocomplete="off" aria-invalid={!!errors.c_private_ttl} /></Field>
      {/if}
      <div>
        <label class="flex items-center gap-2"><input type="checkbox" bind:checked={f.c_soft} /> Soft purge</label>
        <p class="field-hint">Pages the application purges by URL or tag (<span class="mono">X-Ployrix-Cache-Purge</span>) are marked stale instead of removed: the next visitor gets the old page at once (at least 60 s) and the gateway refreshes up to 64 of them itself. <span class="mono">*</span>, logged-in visitors' pages and <span class="mono">user-&lt;id&gt;</span> items are always removed, and so are purges from this panel unless you ask. On with a preset.</p>
      </div>
      <div>
        <label class="flex items-center gap-2"><input type="checkbox" bind:checked={f.c_warm} /> Warm up pages</label>
        <p class="field-hint">The gateway fetches these pages itself (anonymous requests to the route's upstream) after a start, a change of this rule and a purge of everything. With a preset and no list it warms <span class="mono">/</span> and <span class="mono">/wp-sitemap.xml</span>. Sitemap URLs are used only for the route's own hosts.</p>
      </div>
      {#if f.c_warm}
        <div class="grid gap-3.5 sm:grid-cols-2">
          <Field id="mw-c-warm-paths" label="Warm-up paths" error={warmError} hint={warmHost ? 'Type a path and press Enter; pages the gateway has cached for this route are suggested.' : 'Type a path and press Enter, space or comma.'}>
            <PathListInput id="mw-c-warm-paths" label="Warm-up paths" value={warmList} onchange={(l) => (f.c_warm_paths = l.join('\n'))} validate={warmPathProblem} suggestions={WARM_SUGGESTIONS} suggest={cachedPaths} max={64} placeholder="/" />
          </Field>
          <Field id="mw-c-warm-sitemap" label="Sitemap path" error={errors.c_warm_sitemap} hint="A sitemap or sitemap index, e.g. /wp-sitemap.xml."><ComboInput id="mw-c-warm-sitemap" bind:value={f.c_warm_sitemap} suggestions={SITEMAPS} mode="prefix" placeholder="/wp-sitemap.xml" invalid={!!errors.c_warm_sitemap} /></Field>
        </div>
      {/if}
    {/if}
  </section>

  <section class="flex flex-col gap-2.5" aria-label="Browser cache">
    <Field id="mw-bc-mode" label="Browser cache" hint="Cache-Control and Expires for CSS, scripts, fonts, images and media whose response has no caching policy of its own. HTML and API responses, responses that set a cookie, and upstream no-store or private are never changed; signed-in visitors get private.">
      <select id="mw-bc-mode" class="input sm:max-w-md" bind:value={f.bc_mode}>
        <option value="off">Off</option>
        <option value="static">Static assets (every path)</option>
        <option value="wordpress">WordPress (/wp-content and /wp-includes, ?ver= versions)</option>
        <option value="custom">Custom (rules in the configuration document)</option>
      </select>
    </Field>
    {#if f.bc_mode !== 'off'}
      <Field id="mw-bc-ttl" label="Lifetime of unversioned assets (s)" error={errors.bc_ttl} hint={bcHint}>
        <input id="mw-bc-ttl" class="input mono sm:max-w-xs" inputmode="numeric" bind:value={f.bc_ttl} placeholder="2592000" autocomplete="off" aria-invalid={!!errors.bc_ttl} />
      </Field>
    {/if}
  </section>

  <section class="flex flex-col gap-2.5" aria-label="Login guard">
    <label class="flex items-center gap-2 font-medium"><input type="checkbox" bind:checked={f.guard_on} /> Login guard (refuse clients that try to log in too often)</label>
    {#if f.guard_on}
      {#if errors.guard}<p class="field-error" role="alert">{errors.guard}</p>{/if}
      <Field id="mw-g-preset" label="Preset">
        <select id="mw-g-preset" class="input" bind:value={f.guard_preset}>
          <option value="">None (list the login paths)</option>
          <option value="wordpress">WordPress (counts /wp-login.php, closes /xmlrpc.php to refused clients)</option>
        </select>
      </Field>
      <Field id="mw-g-paths" label="Login paths" error={errors.g_paths} hint="Every POST to these paths counts as an attempt."><textarea id="mw-g-paths" class="input mono h-16" bind:value={f.g_paths} spellcheck="false" autocapitalize="off" aria-invalid={!!errors.g_paths}></textarea></Field>
      <div class="grid gap-3.5 sm:grid-cols-3">
        <Field id="mw-g-fail" label="Failures allowed" error={errors.g_failures} hint="Empty: 10."><input id="mw-g-fail" class="input mono" inputmode="numeric" bind:value={f.g_failures} autocomplete="off" aria-invalid={!!errors.g_failures} /></Field>
        <Field id="mw-g-win" label="Window (s)" error={errors.g_window} hint="Empty: 300."><input id="mw-g-win" class="input mono" inputmode="numeric" bind:value={f.g_window} autocomplete="off" aria-invalid={!!errors.g_window} /></Field>
        <Field id="mw-g-ban" label="Refused for (s)" error={errors.g_ban} hint="Empty: 900."><input id="mw-g-ban" class="input mono" inputmode="numeric" bind:value={f.g_ban} autocomplete="off" aria-invalid={!!errors.g_ban} /></Field>
      </div>
    {/if}
  </section>

  <ErrorPagesFields bind:ep={f.ep} {errors} />
</div>
