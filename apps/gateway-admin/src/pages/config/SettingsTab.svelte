<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import Field from '../../components/Field.svelte';
  import Panel from '../../components/Panel.svelte';
  import { api, errorMessage } from '../../lib/api';
  import { toast } from '../../lib/dialogs.svelte';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { attributionLink, configChanged, lastError, outcomeMessage, pathField, statusLines, type GeoipStatus } from '../../lib/geoip';
  import { Loader } from '../../lib/loader.svelte';
  import { session } from '../../lib/session.svelte';
  import { isObject, list, type Item } from '../../lib/gwconfig';
  import {
    CACHE_DEFAULTS,
    cacheToForm,
    clusterToForm,
    formatBytes,
    formToCache,
    formToCluster,
    formToGeoIp,
    geoipToForm,
    formToLimits,
    LIMIT_DEFAULTS,
    limitsToForm,
    PROFILE_VALUES,
    PROTECTIONS,
    MAX_CHALLENGE_PEERS,
    routesUsingCache,
    routesUsingCountries,
    SIZE_UNITS,
    usingAsns,
    validateCache,
    validateCluster,
    validateGeoIp,
    validateLimits,
    type CacheForm,
    type ClusterForm,
    type GeoIpForm,
    type LimitsForm,
    type SizeField,
  } from '../../lib/settings';
  import { brandingOf, brandingToSettings } from '../../lib/errorpages';
  import { SECURITY_PROFILE_TEXT, SECURITY_PROFILES, securityProfileOf, toSecurityHeaders, type SecurityProfile } from '../../lib/securityHeaders';
  import { hasErrors } from '../../lib/validation';
  import Blocked from './Blocked.svelte';
  import BlocklistPanel from './BlocklistPanel.svelte';

  // Limits, the response cache and the cluster. Each block saves into the draft on its own;
  // an empty field means the gateway's default and is not written to the document.
  let { draft, canWrite }: { draft: ConfigDraft; canWrite: boolean } = $props();
  // The cluster's peers are the owner's to change; the server checks this too.
  const owner = $derived(session.me?.user.role === 'owner');

  const doc = $derived(draft.doc ?? {});
  const section = (k: string): Item | null => (isObject(doc[k]) ? (doc[k] as Item) : null);
  const limits = $derived(section('limits'));
  const cache = $derived(section('cache'));
  const cluster = $derived(section('cluster'));
  const geoip = $derived(section('geoip'));

  let lf = $state<LimitsForm>(limitsToForm(null));
  let cf = $state<CacheForm>(cacheToForm(null));
  let kf = $state<ClusterForm>(clusterToForm(null));
  let gf = $state<GeoIpForm>(geoipToForm(null));

  // A form starts from its section and starts over when the section changes (a save, a discard, a JSON edit).
  $effect(() => {
    void JSON.stringify(doc.limits ?? null);
    untrack(() => (lf = limitsToForm(section('limits'))));
  });
  $effect(() => {
    void JSON.stringify(doc.cache ?? null);
    untrack(() => (cf = cacheToForm(section('cache'))));
  });
  $effect(() => {
    void JSON.stringify(doc.cluster ?? null);
    untrack(() => (kf = clusterToForm(section('cluster'))));
  });

  $effect(() => {
    void JSON.stringify(doc.geoip ?? null);
    untrack(() => (gf = geoipToForm(section('geoip'))));
  });

  const same = (a: unknown, b: unknown) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);
  const nextLimits = $derived(formToLimits(limits, lf));
  const nextCache = $derived(formToCache(cache, cf));
  const nextCluster = $derived(formToCluster(cluster, kf));
  const nextGeoip = $derived(formToGeoIp(geoip, gf));
  const limitsDirty = $derived(!same(nextLimits, doc.limits));
  const cacheDirty = $derived(!same(nextCache, doc.cache));
  const clusterDirty = $derived(!same(nextCluster, doc.cluster));
  const geoipDirty = $derived(!same(nextGeoip, doc.geoip));

  const limitErrors = $derived(validateLimits(lf));
  const profileOn = $derived(lf.protection === 'standard' || lf.protection === 'adaptive');
  const cacheErrors = $derived(validateCache(cf, { routesUsingCache: routesUsingCache(list(doc, 'routes')) }));
  const clusterErrors = $derived(validateCluster(kf));
  const le = $derived(limitsDirty ? limitErrors : {});
  const ce = $derived(cacheDirty ? cacheErrors : {});
  const ke = $derived(clusterDirty ? clusterErrors : {});
  const geoipErrors = $derived(validateGeoIp(gf, { countries: routesUsingCountries(list(doc, 'routes')), asns: usingAsns(doc) }));
  const ge = $derived(geoipDirty ? geoipErrors : {});

  // Automatic updates of the databases run in the panel's server, outside the draft: they are
  // saved at once, and an update changes the gateway's configuration on the server.
  const geo = new Loader<GeoipStatus>(() => api.geoipStatus());
  let geoBusy = $state<'' | 'toggle' | 'update'>('');
  onMount(() => void geo.run());
  const gs = $derived(geo.data);
  const gpath = $derived(pathField(gs, gf.database));
  const apath = $derived(pathField(gs, gf.asn_database, 'asn_path'));
  const gerror = $derived(gs ? lastError(gs) : '');
  const attribution = $derived(attributionLink(gs));

  // The server changed the configuration: take it over, unless there are unsaved edits.
  async function takeServerConfig() {
    if (!draft.dirty) await draft.load();
    else toast('The gateway\u2019s configuration changed on the server. Reload the configuration before applying your draft.', 'error');
  }

  async function setAuto(on: boolean) {
    geoBusy = 'toggle';
    try {
      await api.saveGeoipAuto(on);
      toast(on ? 'Automatic updates are on. The first check starts now.' : 'Automatic updates are off. The database in use stays.');
      await geo.run(true);
      if (on) {
        // The check runs in the background; look again for a short while.
        for (let i = 0; i < 6 && !(geo.data?.last_check && geo.data.installed_month); i++) {
          await new Promise((r) => setTimeout(r, 2500));
          await geo.run(true);
        }
        if (geo.data?.installed_month) await takeServerConfig();
      }
    } catch (e) {
      toast(errorMessage(e), 'error');
      await geo.run(true);
    } finally {
      geoBusy = '';
    }
  }

  async function updateNow() {
    geoBusy = 'update';
    try {
      const o = await api.geoipUpdateNow();
      toast(outcomeMessage(o));
      if (configChanged(o)) await takeServerConfig();
    } catch (e) {
      toast(errorMessage(e), 'error');
    } finally {
      geoBusy = '';
      await geo.run(true);
    }
  }

  let branding = $state(true);
  $effect(() => {
    void JSON.stringify(doc.error_pages ?? null);
    untrack(() => (branding = brandingOf(doc)));
  });
  const nextErrorPages = $derived(brandingToSettings(doc.error_pages, branding));
  const errorPagesDirty = $derived(!same(nextErrorPages, doc.error_pages));

  let security = $state<SecurityProfile | ''>('');
  $effect(() => {
    void JSON.stringify(doc.security_headers ?? null);
    untrack(() => (security = securityProfileOf(doc.security_headers)));
  });
  const nextSecurity = $derived(toSecurityHeaders(doc.security_headers, security));
  const securityDirty = $derived(!same(nextSecurity, doc.security_headers));

  // Writes one key of the document; an undefined value removes it.
  function put(key: string, value: Item | undefined) {
    const next: Record<string, unknown> = { ...doc, [key]: value };
    if (value === undefined) delete next[key];
    draft.setDoc(next);
  }
  const reset = {
    limits: () => (lf = limitsToForm(limits)),
    cache: () => (cf = cacheToForm(cache)),
    cluster: () => (kf = clusterToForm(cluster)),
    geoip: () => (gf = geoipToForm(geoip)),
    errorPages: () => (branding = brandingOf(doc)),
    security: () => (security = securityProfileOf(doc.security_headers)),
  };
</script>

{#snippet size(id: string, label: string, s: SizeField, error: string | undefined, hint: string, placeholder: string)}
  <Field {id} {label} {error} {hint}>
    <div class="flex gap-2">
      <input {id} class="input mono min-w-0 flex-1" inputmode="decimal" bind:value={s.value} {placeholder} autocomplete="off" aria-invalid={!!error} />
      <select class="input w-24 shrink-0" bind:value={s.unit} aria-label="{label} unit">
        {#each SIZE_UNITS as u (u)}<option value={u}>{u}</option>{/each}
      </select>
    </div>
  </Field>
{/snippet}

{#snippet num(id: string, label: string, v: string, set: (x: string) => void, error: string | undefined, hint: string, placeholder: string)}
  <Field {id} {label} {error} {hint}>
    <input {id} class="input mono" inputmode="decimal" value={v} oninput={(e) => set(e.currentTarget.value)} {placeholder} autocomplete="off" aria-invalid={!!error} />
  </Field>
{/snippet}

{#if !draft.usable}
  <Blocked {draft} />
{:else}
  <div class="flex flex-col gap-4">
    <Panel title="Limits" description="Bounds on connections, requests and slow clients. Empty fields use the gateway's defaults.">
      <form class="flex flex-col gap-4" onsubmit={(e) => { e.preventDefault(); if (!hasErrors(limitErrors)) put('limits', nextLimits); }} novalidate>
        <fieldset class="m-0 flex min-w-0 flex-col gap-4 border-0 p-0" disabled={!canWrite}>
          <div class="grid gap-3.5 sm:grid-cols-2 lg:grid-cols-3">
            <Field id="lm-prot" label="Protection profile" hint="Fills the overload limits left empty here, on routes and on upstreams. Adaptive adds memory shedding.">
              <select id="lm-prot" class="input" bind:value={lf.protection}>
                <option value="">Off (not set)</option>
                {#each PROTECTIONS as p (p)}<option value={p}>{p === 'off' ? 'Off' : p === 'standard' ? 'Standard' : 'Adaptive'}</option>{/each}
              </select>
            </Field>
            {@render num('lm-total', 'Connections in total', lf.max_connections, (x) => (lf.max_connections = x), le.max_connections, 'Across all listeners, HTTP/3 included. 0: no total. 0 to 10,000,000.', profileOn ? String(PROFILE_VALUES.total_connections) : 'off')}
            {@render num('lm-tenant', 'Requests per tenant in flight', lf.max_in_flight_per_tenant, (x) => (lf.max_in_flight_per_tenant = x), le.max_in_flight_per_tenant, 'Across all of a tenant\'s routes. Over it: 503 at once. 0: no limit.', profileOn ? String(PROFILE_VALUES.tenant_in_flight) : 'off')}
            <Field id="lm-mem" label="Memory shedding" hint="Refuses new requests (503) near the memory limit; health checks, ACME and the admin API are never refused.">
              <select id="lm-mem" class="input" bind:value={lf.memory}>
                <option value="profile">{lf.protection === 'adaptive' ? 'From profile (on)' : 'From profile (off)'}</option>
                <option value="on">On</option>
                <option value="off">Off</option>
              </select>
            </Field>
            {#if lf.memory === 'on'}
              {@render num('lm-mhigh', 'Shed from (% of limit)', lf.memory_high_percent, (x) => (lf.memory_high_percent = x), le.memory_high_percent, 'cgroup memory.max, else host memory. 2 to 99.', '90')}
              {@render num('lm-mlow', 'Resume at (% of limit)', lf.memory_low_percent, (x) => (lf.memory_low_percent = x), le.memory_low_percent, 'Below the shed mark, so it does not flap.', '80')}
            {/if}
          </div>
          <div class="grid gap-3.5 sm:grid-cols-2 lg:grid-cols-3">
            {@render num('lm-conn', 'Connections per listener', lf.max_connections_per_listener, (x) => (lf.max_connections_per_listener = x), le.max_connections_per_listener, 'Open connections one listener accepts. 1 to 1,000,000.', String(LIMIT_DEFAULTS.max_connections_per_listener))}
            {@render num('lm-cpc', 'Connections per client', lf.max_connections_per_client, (x) => (lf.max_connections_per_client = x), le.max_connections_per_client, 'Per IPv4 address or IPv6 /64, across listeners. Trusted proxies are not counted. 0: no limit.', String(LIMIT_DEFAULTS.max_connections_per_client))}
            {@render num('lm-rpc', 'Requests per client in flight', lf.max_requests_per_client, (x) => (lf.max_requests_per_client = x), le.max_requests_per_client, 'At once, HTTP/2 streams included. Over the limit: 429. 0: no limit. Empty: 256 under a protection profile, else no limit.', profileOn ? String(PROFILE_VALUES.requests_per_client) : 'off')}
            {@render num('lm-hdr', 'Request headers', lf.max_request_headers, (x) => (lf.max_request_headers = x), le.max_request_headers, 'Most headers in one request. 8 to 1000.', String(LIMIT_DEFAULTS.max_request_headers))}
            {@render size('lm-body', 'Request body size', lf.max_request_body_bytes, le.max_request_body_bytes, 'Larger bodies get 413. 0 refuses every body.', formatBytes(LIMIT_DEFAULTS.max_request_body_bytes))}
            {@render num('lm-rate', 'Slowest body rate (bytes/s)', lf.min_request_body_rate, (x) => (lf.min_request_body_rate = x), le.min_request_body_rate, 'Average rate tolerated after the first 10 s. 0: no check.', String(LIMIT_DEFAULTS.min_request_body_rate))}
          </div>
          <div class="grid gap-3.5 sm:grid-cols-2 lg:grid-cols-3">
            {@render num('lm-hto', 'Header timeout (s)', lf.request_header_timeout_ms, (x) => (lf.request_header_timeout_ms = x), le.request_header_timeout_ms, 'Time to read the request headers. 0.1 to 600.', String(LIMIT_DEFAULTS.request_header_timeout_ms / 1000))}
            {@render num('lm-tls', 'TLS handshake timeout (s)', lf.tls_handshake_timeout_ms, (x) => (lf.tls_handshake_timeout_ms = x), le.tls_handshake_timeout_ms, '0.1 to 600.', String(LIMIT_DEFAULTS.tls_handshake_timeout_ms / 1000))}
            {@render num('lm-bidle', 'Body idle timeout (s)', lf.request_body_idle_timeout_ms, (x) => (lf.request_body_idle_timeout_ms = x), le.request_body_idle_timeout_ms, 'Longest wait for the next piece of a body. 0.1 to 3600.', String(LIMIT_DEFAULTS.request_body_idle_timeout_ms / 1000))}
            {@render num('lm-btot', 'Body total timeout (s)', lf.request_body_timeout_ms, (x) => (lf.request_body_timeout_ms = x), le.request_body_timeout_ms, 'Longest a whole body may take. 1 to 86400.', String(LIMIT_DEFAULTS.request_body_timeout_ms / 1000))}
            {@render num('lm-idle', 'Idle connection timeout (s)', lf.idle_connection_timeout_ms, (x) => (lf.idle_connection_timeout_ms = x), le.idle_connection_timeout_ms, 'Closes connections with no request in flight. Keep it longer than a load balancer in front does (often 60 s). 0: off; else 0.1 to 86400.', String(LIMIT_DEFAULTS.idle_connection_timeout_ms / 1000))}
            {@render num('lm-cwt', 'Slow reader timeout (s)', lf.client_write_timeout_ms, (x) => (lf.client_write_timeout_ms = x), le.client_write_timeout_ms, 'Longest a response may wait for the client to read on. 0: off; else 0.1 to 86400.', String(LIMIT_DEFAULTS.client_write_timeout_ms / 1000))}
          </div>
        </fieldset>
        <p class="text-xs text-muted">No restart needed. New connections and requests use the new values. Connection limits apply to running listeners too: a lowered limit admits nobody new until enough connections have closed.</p>
        {#if canWrite}
          <div class="flex justify-end gap-2">
            <button type="button" class="btn" onclick={reset.limits} disabled={!limitsDirty}>Reset</button>
            <button type="submit" class="btn btn-primary" disabled={!limitsDirty || hasErrors(limitErrors)}>Save to draft</button>
          </div>
        {/if}
      </form>
    </Panel>

    <Panel title="Response cache" description="The cache routes opt in to with the cache middleware. A memory tier, and optionally a disk tier that survives restarts.">
      <form class="flex flex-col gap-4" onsubmit={(e) => { e.preventDefault(); if (!hasErrors(cacheErrors)) put('cache', nextCache); }} novalidate>
        <fieldset class="m-0 flex min-w-0 flex-col gap-4 border-0 p-0" disabled={!canWrite}>
          <div>
            <label class="flex items-center gap-2 font-medium"><input type="checkbox" bind:checked={cf.enabled} aria-invalid={!!ce.enabled} /> Turn on the response cache</label>
            {#if ce.enabled}<p class="field-error" role="alert">{ce.enabled}</p>{/if}
          </div>
          {#if cf.enabled}
            <div class="grid gap-3.5 sm:grid-cols-2">
              {@render size('ca-mem', 'Memory', cf.memory, ce.memory, 'For cached responses (headers and bodies). 1 MiB to 1 TiB.', formatBytes(CACHE_DEFAULTS.memory_bytes))}
              {@render size('ca-obj', 'Largest cached response', cf.max_object, ce.max_object, 'Larger responses pass through without being stored. At most a quarter of the memory.', formatBytes(CACHE_DEFAULTS.max_object_bytes))}
            </div>
            <fieldset class="m-0 flex min-w-0 flex-col gap-3 rounded-lg border border-line p-3">
              <legend class="label px-1">Disk tier</legend>
              <label class="flex items-center gap-2"><input type="checkbox" bind:checked={cf.disk_enabled} /> Also keep stored responses on disk (survive restarts, answer when memory has evicted them)</label>
              {#if cf.disk_enabled}
                <div class="grid gap-3.5 sm:grid-cols-2">
                  <Field id="ca-path" label="Directory" error={ce.disk_path} hint="Absolute path of a directory only the gateway uses. Created with mode 0700."><input id="ca-path" class="input mono" bind:value={cf.disk_path} autocomplete="off" autocapitalize="off" spellcheck="false" aria-invalid={!!ce.disk_path} /></Field>
                  {@render size('ca-dmax', 'Disk size', cf.disk_max, ce.disk_max, '16 MiB to 16 TiB.', formatBytes(CACHE_DEFAULTS.disk_max_bytes))}
                </div>
              {/if}
            </fieldset>
          {/if}
        </fieldset>
        <p class="text-xs text-muted">No restart needed: the cache is resized and the disk directory opened when the configuration is applied. Turning the cache off needs every route to drop its cache middleware first.</p>
        {#if canWrite}
          <div class="flex justify-end gap-2">
            <button type="button" class="btn" onclick={reset.cache} disabled={!cacheDirty}>Reset</button>
            <button type="submit" class="btn btn-primary" disabled={!cacheDirty || hasErrors(cacheErrors)}>Save to draft</button>
          </div>
        {/if}
      </form>
    </Panel>

    <Panel title="Error pages" description="The gateway's own pages for a missing route, an upstream that is down and other errors. Routes can replace them with their own.">
      <form class="flex flex-col gap-4" onsubmit={(e) => { e.preventDefault(); put('error_pages', nextErrorPages); }} novalidate>
        <fieldset class="m-0 flex min-w-0 flex-col gap-4 border-0 p-0" disabled={!canWrite}>
          <div>
            <label class="flex items-center gap-2 font-medium"><input type="checkbox" bind:checked={branding} /> Branding on error pages</label>
            <p class="field-hint">Shows the Ployrix logo and a "Served by Ployrix Gateway" link; off gives a neutral page (white label).</p>
          </div>
        </fieldset>
        {#if canWrite}
          <div class="flex justify-end gap-2">
            <button type="button" class="btn" onclick={reset.errorPages} disabled={!errorPagesDirty}>Reset</button>
            <button type="submit" class="btn btn-primary" disabled={!errorPagesDirty}>Save to draft</button>
          </div>
        {/if}
      </form>
    </Panel>

    <Panel title="Security headers" description="The profile of routes that do not choose their own (route editor, Middlewares). Headers a response already has, from the upstream or the route's response headers, are never replaced.">
      <form class="flex flex-col gap-4" onsubmit={(e) => { e.preventDefault(); put('security_headers', nextSecurity); }} novalidate>
        <fieldset class="m-0 flex min-w-0 flex-col gap-4 border-0 p-0" disabled={!canWrite}>
          <Field id="set-sh" label="Default profile" hint={security === '' ? 'Off: routes without a profile get no security headers.' : SECURITY_PROFILE_TEXT[security].hint}>
            <select id="set-sh" class="input sm:max-w-md" bind:value={security}>
              <option value="">Off (no default)</option>
              {#each SECURITY_PROFILES as p (p)}<option value={p}>{SECURITY_PROFILE_TEXT[p].label}</option>{/each}
            </select>
          </Field>
        </fieldset>
        {#if canWrite}
          <div class="flex justify-end gap-2">
            <button type="button" class="btn" onclick={reset.security} disabled={!securityDirty}>Reset</button>
            <button type="submit" class="btn btn-primary" disabled={!securityDirty}>Save to draft</button>
          </div>
        {/if}
      </form>
    </Panel>

    <BlocklistPanel section={section('blocklist')} asnDatabase={typeof geoip?.asn_database === 'string'} {canWrite} {owner} onsave={(v) => put('blocklist', v)} />

    <Panel title="Country and network databases" description="Where the country and network filters look visitors up. MaxMind DB format: GeoLite2, DB-IP Lite or IPinfo.">
      <div class="flex flex-col gap-4">
        {#if gs?.available}
          <div class="flex flex-col gap-2" aria-label="Automatic updates">
            <label class="flex items-center gap-2 font-medium">
              <input type="checkbox" checked={gs.enabled} disabled={!canWrite || geoBusy !== ''} onchange={(e) => void setAuto(e.currentTarget.checked)} />
              Update automatically every month (DB-IP Lite)
            </label>
            <p class="text-xs text-muted">Source: {gs.source}. The panel fetches the new files when a month starts, checks them, and points the gateway at them through a normal configuration version. A failed download keeps the databases in use.</p>
            <ul class="m-0 flex list-none flex-col gap-0.5 p-0 text-xs text-muted" aria-live="polite">
              {#each statusLines(gs) as line (line)}<li>{line}</li>{/each}
            </ul>
            {#if gerror}<p class="field-error mt-0" role="alert">Last check failed: {gerror}</p>{/if}
            {#if canWrite}
              <div>
                <button type="button" class="btn btn-sm" onclick={() => void updateNow()} disabled={geoBusy !== ''}>{geoBusy === 'update' ? 'Checking…' : 'Update now'}</button>
              </div>
            {/if}
          </div>
        {:else if gs}
          <p class="text-xs text-muted">Automatic updates are not set up on this server: start the panel with <span class="mono">--geoip-dir</span> (the installer does). Until then, use your own file below.</p>
        {/if}
        <form class="flex flex-col gap-4" onsubmit={(e) => { e.preventDefault(); if (!hasErrors(geoipErrors)) put('geoip', nextGeoip); }} novalidate>
          <fieldset class="m-0 flex min-w-0 flex-col gap-4 border-0 p-0" disabled={!canWrite}>
            <Field id="geo-db" label={gpath.readonly ? 'Country database (managed by automatic updates)' : 'Country database'} error={ge.database} hint={gpath.readonly ? 'Set by the panel at every update. Turn automatic updates off to use your own file.' : 'Absolute path of the .mmdb file on the gateway\u2019s host. Empty: no database.'}>
              {#if gpath.readonly}
                <input id="geo-db" class="input mono" value={gpath.value} readonly aria-readonly="true" />
              {:else}
                <input id="geo-db" class="input mono" bind:value={gf.database} autocomplete="off" autocapitalize="off" spellcheck="false" aria-invalid={!!ge.database} placeholder="/var/lib/ployrix/GeoLite2-Country.mmdb" />
              {/if}
            </Field>
            <Field id="asn-db" label={apath.readonly ? 'Network database (managed by automatic updates)' : 'Network database'} error={ge.asn_database} hint={apath.readonly ? 'Loaded only while a filter names an AS number.' : 'Absolute path of the .mmdb file with AS numbers. Loaded only while a filter names one.'}>
              {#if apath.readonly}
                <input id="asn-db" class="input mono" value={apath.value} readonly aria-readonly="true" />
              {:else}
                <input id="asn-db" class="input mono" bind:value={gf.asn_database} autocomplete="off" autocapitalize="off" spellcheck="false" aria-invalid={!!ge.asn_database} placeholder="/var/lib/ployrix/GeoLite2-ASN.mmdb" />
              {/if}
            </Field>
          </fieldset>
          <p class="text-xs text-muted">The files are read again every time a configuration is applied, so replacing one and applying picks up the new data; a file that cannot be read or holds something else refuses the apply. The gateway does not ship a database: GeoLite2 needs a free MaxMind account and licence, DB-IP Lite is CC BY 4.0 and needs an attribution link on your site. Country lookups are approximate.</p>
          {#if attribution}
            <p class="text-xs text-muted">
              {#if attribution.url}<a class="link" href={attribution.url} target="_blank" rel="noopener noreferrer">{attribution.text}</a>{:else}{attribution.text}{/if}
              (CC BY 4.0).
            </p>
          {/if}
          {#if canWrite && !gpath.readonly}
            <div class="flex justify-end gap-2">
              <button type="button" class="btn" onclick={reset.geoip} disabled={!geoipDirty}>Reset</button>
              <button type="submit" class="btn btn-primary" disabled={!geoipDirty || hasErrors(geoipErrors)}>Save to draft</button>
            </div>
          {/if}
        </form>
      </div>
    </Panel>

    <Panel title="Cluster" description="Several gateway nodes serving the same names: a CA's HTTP-01 validation may reach any of them.">
      <form class="flex flex-col gap-4" onsubmit={(e) => { e.preventDefault(); if (!hasErrors(clusterErrors)) put('cluster', nextCluster); }} novalidate>
        <fieldset class="m-0 flex min-w-0 flex-col gap-4 border-0 p-0" disabled={!canWrite || !owner}>
          <Field id="cl-peers" label="Challenge peers" error={ke.peers} hint="HTTP listener addresses of the other nodes, one per line (ip:port or [ipv6]:port), up to {MAX_CHALLENGE_PEERS}. A challenge this node does not know is asked of them in turn over plain HTTP (2 s each). Empty: single node.">
            <textarea id="cl-peers" class="input mono h-24" bind:value={kf.peers} spellcheck="false" autocapitalize="off" aria-invalid={!!ke.peers} placeholder="10.0.0.2:80"></textarea>
          </Field>
        </fieldset>
        <p class="text-xs text-muted">{owner ? 'No restart needed.' : 'Read-only: only owners change the peers this gateway asks and believes.'}</p>
        {#if canWrite && owner}
          <div class="flex justify-end gap-2">
            <button type="button" class="btn" onclick={reset.cluster} disabled={!clusterDirty}>Reset</button>
            <button type="submit" class="btn btn-primary" disabled={!clusterDirty || hasErrors(clusterErrors)}>Save to draft</button>
          </div>
        {/if}
      </form>
    </Panel>
  </div>
{/if}
