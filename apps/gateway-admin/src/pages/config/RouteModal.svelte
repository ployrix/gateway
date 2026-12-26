<script lang="ts">
  import { untrack } from 'svelte';
  import CheckGroup from '../../components/CheckGroup.svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Field from '../../components/Field.svelte';
  import FolderPicker from '../../components/FolderPicker.svelte';
  import Modal from '../../components/Modal.svelte';
  import RowsEditor from '../../components/RowsEditor.svelte';
  import { api, errorMessage } from '../../lib/api';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { ACTIONS, formToRoute, REDIRECT_CHOICES, routeToForm } from '../../lib/forms';
  import { commonTenant, isRaw, list, merge, str, strs, upsert, type Item } from '../../lib/gwconfig';
  import { formToMiddlewares, matchFields, matchToForm, METHODS, middlewareSummary, middlewareToForm, ruledHeader, validateForwardAuth, validateMatch, validateMiddleware, type MatchForm, type MiddlewareForm } from '../../lib/middleware';
  import { formToRouteLimits, routeLimitPlaceholders, routeLimitsToForm, validateRouteLimits, type RouteLimitsForm } from '../../lib/routeLimits';
  import { formatBytes, LIMIT_DEFAULTS, protectionOf, PROTECTIONS, SIZE_UNITS } from '../../lib/settings';
  import { securityProfileOf } from '../../lib/securityHeaders';
  import { hasErrors, splitList, validateRoute, type RouteForm } from '../../lib/validation';
  import { apiAuthFields, apiAuthToForm, configProblems, hasApiSettings, routeAuthErrors, validateApiAuth, type ApiAuthForm } from '../../lib/apigw';
  import { listOf, type ProviderList } from '../../lib/idproviders';
  import { modules } from '../../lib/modules.svelte';
  import { isObject } from '../../lib/gwconfig';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import { modeLabel, modeTone, policyHref, routeWafMode } from '../../lib/waf';
  import { aiRouteErrors, aiRouteServerErrors, routeModelChoices, sectionOf } from '../../lib/aigw';
  import ApiAuthFields from './ApiAuthFields.svelte';
  import MiddlewareFields from './MiddlewareFields.svelte';
  import TrafficFields from './TrafficFields.svelte';
  import PipelineFields from './PipelineFields.svelte';
  import { withOrder } from '../../lib/pipeline';
  import { formToTraffic, trafficToForm, validateTraffic, type TrafficForm } from '../../lib/routeTraffic';

  let { open = $bindable(false), draft, editing }: { open: boolean; draft: ConfigDraft; editing: { index: number; item: Item } | null } = $props();

  type Section = 'general' | 'matching' | 'middlewares' | 'order' | 'limits' | 'traffic';
  const doc = $derived(draft.doc ?? {});
  const routes = $derived(list(doc, 'routes'));
  const listeners = $derived(list(doc, 'listeners'));
  const listenerNames = $derived(listeners.map((l) => str(l, 'name')));
  const upstreamIds = $derived(list(doc, 'upstreams').map((u) => str(u, 'id')));

  let section = $state<Section>('general');
  let f = $state<RouteForm>(routeToForm(null, { tenant: '', listeners: [] }));
  let m = $state<MatchForm>(matchToForm(null));
  let mw = $state<MiddlewareForm>(middlewareToForm(null));
  let auth = $state<ApiAuthForm>(apiAuthToForm(null));
  let lim = $state<RouteLimitsForm>(routeLimitsToForm(null));
  let tr = $state<TrafficForm>(trafficToForm(null));
  /** `middlewares.order` and `middlewares.disabled`. */
  let ord = $state<{ order: string[]; disabled: string[] }>({ order: [], disabled: [] });
  /** The gateway's own refusals of this route's API authentication (from a check before saving). */
  let authServer = $state<Record<string, string>>({});
  /** The gateway's own refusals of the AI action (`action`, `models.N`, `auth`, `cache`, `compress`). */
  let aiServer = $state<Record<string, string>>({});
  let hostsText = $state('');
  let tried = $state(false);
  let busy = $state(false);
  let error = $state('');
  /** The form as it was opened, to tell whether there are unsaved edits. */
  let opened = $state('');
  const snapshot = () => JSON.stringify([f, m, mw, auth, lim, tr, ord, hostsText]);
  const dirty = $derived(open && opened !== '' && snapshot() !== opened);
  /** The route as the form has it (passwords not yet hashed), for the order preview. */
  const liveMiddlewares = $derived.by(() => {
    if (f.action === 'redirect_https') return undefined;
    const original = (editing?.item.middlewares as Item | undefined) ?? null;
    const base = formToMiddlewares(original, { ...mw, users: mw.users.map((u) => ({ ...u, hash: u.hash || '$2b$04$preview' })) });
    const withAuth = merge(base ?? null, apiAuthFields(original, auth));
    return Object.keys(withAuth).length ? withAuth : undefined;
  });
  const liveRoute = $derived(merge(formToRoute(editing?.item ?? null, { ...f, hosts: splitList(hostsText) }), { ...matchFields(m), middlewares: withOrder(liveMiddlewares, ord.order, ord.disabled), limits: formToRouteLimits(editing?.item.limits, lim), ...(f.action === 'forward' ? formToTraffic(editing?.item ?? null, tr) : { retry: undefined, mirror: undefined }) }));

  $effect(() => {
    if (!open) return;
    untrack(() => {
      const web = listeners.filter((l) => !isRaw(l)).map((l) => str(l, 'name'));
      f = routeToForm(editing?.item ?? null, { tenant: commonTenant(doc), listeners: web });
      m = matchToForm(editing?.item ?? null);
      mw = middlewareToForm((editing?.item.middlewares as Item | undefined) ?? null);
      auth = apiAuthToForm((editing?.item.middlewares as Item | undefined) ?? null);
      lim = routeLimitsToForm(editing?.item.limits);
      tr = trafficToForm(editing?.item ?? null);
      const em = (editing?.item.middlewares as Item | undefined) ?? null;
      ord = { order: strs(em ?? {}, 'order'), disabled: strs(em ?? {}, 'disabled') };
      authServer = {};
      aiServer = {};
      hostsText = f.hosts.join('\n');
      section = 'general';
      tried = false;
      error = '';
      opened = snapshot();
    });
  });

  const hosts = $derived(splitList(hostsText));
  const general = $derived(validateRoute({ ...f, hosts }, { otherIds: routes.filter((_, i) => i !== editing?.index).map((r) => str(r, 'id')), listeners: listenerNames, upstreams: upstreamIds, exact: m.path_exact }));
  const matching = $derived(validateMatch(m));
  const globalProtection = $derived(isObject(doc.limits) ? protectionOf(doc.limits.protection) : '');
  const limitErrors = $derived(validateRouteLimits(lim, globalProtection));
  const limitHints = $derived(routeLimitPlaceholders(lim, globalProtection));
  const bodyLimit = $derived(formatBytes(isObject(doc.limits) && typeof doc.limits.max_request_body_bytes === 'number' ? doc.limits.max_request_body_bytes : LIMIT_DEFAULTS.max_request_body_bytes));
  const shownLimits = $derived(tried ? limitErrors : {});
  const upstreamTenants = $derived(list(doc, 'upstreams').map((u) => ({ id: str(u, 'id'), tenant: str(u, 'tenant') })));
  // Retries and mirrors belong to forward routes only; other actions drop them.
  const forwards = $derived(f.action === 'forward');
  const trafficErrors = $derived(forwards ? validateTraffic(tr, { upstream: f.upstream, upstreams: upstreamTenants, tenant: f.tenant }) : {});
  const shownTraffic = $derived(tried ? trafficErrors : {});
  const mwErrors = $derived.by(() => {
    const e = { ...validateMiddleware(mw), ...validateForwardAuth(mw, { upstreams: upstreamTenants, tenant: f.tenant, apiAuth: auth.kind !== 'none' }) };
    if (mw.cache_on) {
      if (f.action !== 'forward' && f.action !== 'php') e.cache = 'Only forward and PHP routes can be cached.';
      else if (!doc.cache) e.cache = 'Caching needs the top-level "cache" settings. Add them in the JSON tab first.';
    }
    if (f.action === 'redirect') mw.response_headers.forEach((r, i) => {
      if (ruledHeader(r.name) === 'location') e[`res.${i}`] = 'A redirect route sets Location from its address; remove this header.';
    });
    if (f.action === 'redirect_https' && middlewareSummary(formToMiddlewares(null, { ...mw, users: mw.users.map((u) => ({ ...u, hash: u.hash || 'x' })) }))) e.redirect = 'A route that redirects to HTTPS cannot have middlewares. Clear them or change the action.';
    return e;
  });
  const refs = (kind: ProviderList) => listOf(doc, kind).map((p) => ({ id: str(p, 'id'), tenant: str(p, 'tenant') }));
  const providerList = $derived(refs('jwt_providers'));
  const introspectionList = $derived(refs('introspection_providers'));
  const oidcList = $derived(refs('oidc_clients'));
  const ldapList = $derived(refs('ldap_directories'));
  const plainListeners = $derived(f.listeners.filter((n) => listeners.some((l) => str(l, 'name') === n && str(l, 'protocol') !== 'https')));
  // The section shows while the module runs, and for a route that already has the setting.
  // The WAF mode is read-only here: it is edited with the route's policy, exclusions and all.
  const wafOff = $derived(modules.hidden.some((h) => h.module.id === 'waf'));
  const wafMode = $derived(routeWafMode(editing?.item));
  const apiGwOff = $derived(modules.hidden.some((h) => h.module.id === 'api_gateway'));
  const showAuth = $derived(!apiGwOff || auth.kind !== 'none');
  const authErrors = $derived(
    validateApiAuth(auth, {
      action: f.action, basicAuth: mw.users.length > 0, cache: mw.cache_on, providers: providerList, introspection: introspectionList, oidc: oidcList, ldap: ldapList,
      routeTenant: f.tenant, hasSection: isObject(doc.api_gateway), plainListeners, rateKey: mw.rl_on ? mw.rl_key : null,
    }),
  );
  // The AI action: offered while the module runs (and kept for a route that already has it).
  const aiOff = $derived(modules.hidden.some((h) => h.module.id === 'ai_gateway'));
  const actions = $derived(ACTIONS.filter((a) => a.value !== 'ai' || !aiOff || f.action === 'ai'));
  const aiSection = $derived(isObject(doc.ai_gateway) ? sectionOf({ version: null, ai_gateway: doc.ai_gateway }) : null);
  const aiModels = $derived(aiSection ? routeModelChoices(aiSection, f.tenant) : []);
  const aiErrors = $derived<Record<string, string>>(
    f.action === 'ai' ? aiRouteErrors({ models: f.ai_models ?? [], tenant: f.tenant, authKind: auth.kind, cache: mw.cache_on, compress: mw.compress, section: aiSection }) : {},
  );
  const aiGeneral = $derived(Object.fromEntries(Object.entries({ ...(tried ? aiErrors : {}), ...aiServer }).filter(([k]) => k === 'action' || k.startsWith('models'))));
  const aiModelsError = $derived(Object.entries(aiGeneral).filter(([k]) => k.startsWith('models')).map(([, v]) => v).join(' '));
  const shownGeneral = $derived(tried ? general : {});
  const shownMatch = $derived(tried ? matching : {});
  const shownAuth = $derived<Record<string, string>>({ ...(tried ? authErrors : {}), ...authServer, ...((tried && aiErrors.auth) || aiServer.auth ? { auth: aiServer.auth ?? aiErrors.auth ?? '' } : {}) });
  // The rate limit's key is checked with the authentication but shown at the rate limit.
  const aiMw = $derived<Record<string, string>>(Object.fromEntries(Object.entries({ ...(tried ? aiErrors : {}), ...aiServer }).filter(([k]) => k === 'cache' || k === 'compress')));
  const shownMw = $derived<Record<string, string>>({ ...(tried ? mwErrors : {}), ...aiMw, ...(shownAuth.rl_key ? { rl_key: shownAuth.rl_key } : {}) });
  const aiGeneralFail = $derived(Object.keys(aiErrors).some((k) => k === 'action' || k.startsWith('models')));
  const aiMwFail = $derived(Object.keys(aiErrors).some((k) => k === 'auth' || k === 'cache' || k === 'compress'));
  const failing = $derived<Section | null>(hasErrors(general) || aiGeneralFail ? 'general' : hasErrors(matching) ? 'matching' : hasErrors(mwErrors) || hasErrors(authErrors) || aiMwFail ? 'middlewares' : hasErrors(limitErrors) ? 'limits' : hasErrors(trafficErrors) ? 'traffic' : null);

  async function save(e: SubmitEvent) {
    e.preventDefault();
    tried = true;
    if (failing) {
      section = failing;
      return;
    }
    busy = true;
    error = '';
    authServer = {};
    aiServer = {};
    try {
      // New passwords go to the server and come back as hashes; the plain text never reaches the draft.
      const users = [];
      for (const u of mw.users) users.push(u.password !== '' ? { ...u, hash: (await api.basicAuthHash(u.password)).hash, password: '' } : u);
      const original = (editing?.item.middlewares as Item | undefined) ?? null;
      let mws = f.action === 'redirect_https' ? undefined : formToMiddlewares(original, { ...mw, users });
      if (f.action !== 'redirect_https') {
        const withAuth = merge(mws ?? null, apiAuthFields(original, auth));
        mws = withOrder(Object.keys(withAuth).length ? withAuth : undefined, ord.order, ord.disabled);
      }
      const item = merge(formToRoute(editing?.item ?? null, { ...f, hosts }), { ...matchFields(m), middlewares: mws, limits: formToRouteLimits(editing?.item.limits, lim), ...(forwards ? formToTraffic(editing?.item ?? null, tr) : { retry: undefined, mirror: undefined }) });
      let next = upsert(doc, 'routes', item, editing?.index ?? null);
      // The route middlewares need the section, even without any consumer yet.
      if (auth.kind !== 'none' && !isObject(next.api_gateway)) next = { ...next, api_gateway: {} };
      // The gateway's verdict on this route's authentication shows next to its fields; problems
      // elsewhere in the draft are left to the apply bar.
      if (auth.kind !== 'none' || hasApiSettings(original) || (mw.rl_on && mw.rl_key !== 'ip') || f.action === 'ai') {
        const index = editing?.index ?? routes.length;
        const v = await api.validate(next).catch(() => null);
        const problems = v && !v.valid && v.error ? configProblems(v.error) : [];
        const mine = routeAuthErrors(problems, index);
        const ai = f.action === 'ai' ? aiRouteServerErrors(problems, index) : {};
        if (hasErrors(mine) || hasErrors(ai)) {
          authServer = mine;
          aiServer = ai;
          section = Object.keys(ai).some((k) => k === 'action' || k.startsWith('models')) ? 'general' : 'middlewares';
          return;
        }
      }
      draft.setDoc(next);
      open = false;
    } catch (err) {
      error = errorMessage(err);
    } finally {
      busy = false;
    }
  }

  const marks = $derived<Record<Section, boolean>>({ general: (tried && (hasErrors(general) || aiGeneralFail)) || hasErrors(aiGeneral), matching: tried && hasErrors(matching), middlewares: (tried && (hasErrors(mwErrors) || aiMwFail)) || hasErrors(aiServer), order: false, limits: tried && hasErrors(limitErrors), traffic: tried && hasErrors(trafficErrors) });
  const tabsList = $derived<{ id: Section; label: string }[]>([
    { id: 'general', label: 'General' },
    { id: 'matching', label: 'Matching' },
    { id: 'middlewares', label: 'Middlewares' },
    ...(f.action !== 'redirect_https' ? [{ id: 'order' as const, label: 'Order' }] : []),
    { id: 'limits', label: 'Limits' },
    ...(forwards ? [{ id: 'traffic' as const, label: 'Retries & mirror' }] : []),
  ]);
</script>

<Modal bind:open {dirty} size="lg" title={editing ? `Edit route ${str(editing.item, 'id')}` : 'Add route'} description="Changes go to the draft. Nothing reaches the gateway until you apply.">
  <form class="flex flex-col gap-3.5" onsubmit={save} novalidate>
    <div class="tabs">
      <div role="tablist" aria-label="Route settings" class="flex gap-1">
        {#each tabsList as t (t.id)}
          <button type="button" role="tab" class="tab" id="rt-tab-{t.id}" aria-selected={section === t.id} aria-controls="rt-panel" onclick={() => (section = t.id)}>{t.label}{#if marks[t.id]}<span class="text-bad" aria-label="has errors"> !</span>{/if}</button>
        {/each}
      </div>
    </div>
    <div id="rt-panel" role="tabpanel" aria-labelledby="rt-tab-{section}" class="flex flex-col gap-3.5">
      {#if section === 'general'}
        <div class="grid gap-3.5 sm:grid-cols-2">
          <Field id="rt-id" label="Id" error={shownGeneral.id}><input id="rt-id" class="input mono" bind:value={f.id} autocomplete="off" aria-invalid={!!shownGeneral.id} /></Field>
          <Field id="rt-tenant" label="Tenant" error={shownGeneral.tenant} hint="Owner of the route. Its upstream must have the same tenant."><input id="rt-tenant" class="input mono" bind:value={f.tenant} autocomplete="off" aria-invalid={!!shownGeneral.tenant} /></Field>
        </div>
        <Field id="rt-hosts" label="Hosts" error={shownGeneral.hosts} hint="One per line. Exact names, *.example.com, or * for everything else."><textarea id="rt-hosts" class="input mono h-20" bind:value={hostsText} spellcheck="false" autocapitalize="off" aria-invalid={!!shownGeneral.hosts}></textarea></Field>
        <Field id="rt-path" label="Path prefix" error={shownGeneral.path_prefix} hint="/api matches /api and /api/x, not /apix."><input id="rt-path" class="input mono" bind:value={f.path_prefix} autocomplete="off" aria-invalid={!!shownGeneral.path_prefix} /></Field>
        <CheckGroup legend="Listeners" options={listenerNames} bind:selected={f.listeners} error={shownGeneral.listeners} empty="Add a listener first (Listeners tab)." />
        {#if !wafOff || wafMode}
          <div class="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-sunken px-3 py-2.5">
            <div class="min-w-0">
              <p class="label mb-0.5">Web application firewall</p>
              {#if editing}
                <StatusBadge tone={modeTone(wafMode)} text={modeLabel(wafMode)} />
                <span class="ml-2 text-[13px] text-muted">{wafMode === 'block' ? 'Blocks matching requests; 503 while the WAF is down unless set otherwise.' : wafMode === 'detect' ? 'Logs matches, blocks nothing.' : wafMode === 'off' ? 'Policy kept, no inspection.' : 'Requests are not inspected.'}</span>
              {:else}<span class="text-[13px] text-muted">Choose a mode under Policies once the route is saved.</span>{/if}
            </div>
            {#if editing}<a class="btn btn-sm" href={policyHref(str(editing.item, 'id'))}>{wafMode ? 'Open policy' : 'Protect'}</a>{/if}
          </div>
        {/if}
        <Field id="rt-action" label="Action" error={aiGeneral.action ?? ''}>
          <select id="rt-action" class="input" bind:value={f.action} aria-invalid={!!aiGeneral.action}>
            {#each actions as a (a.value)}<option value={a.value}>{a.label}</option>{/each}
            {#if !ACTIONS.some((a) => a.value === f.action)}<option value={f.action}>{f.action}</option>{/if}
          </select>
        </Field>
        {#if f.action === 'forward'}
          <Field id="rt-upstream" label="Upstream" error={shownGeneral.upstream}>
            <select id="rt-upstream" class="input" bind:value={f.upstream} aria-invalid={!!shownGeneral.upstream}>
              <option value="">Choose…</option>
              {#each upstreamIds as u (u)}<option value={u}>{u}</option>{/each}
              {#if f.upstream && !upstreamIds.includes(f.upstream)}<option value={f.upstream}>{f.upstream} (missing)</option>{/if}
            </select>
          </Field>
        {:else if f.action === 'redirect'}
          <Field id="rt-to" label="Send visitors to" error={shownGeneral.to} hint="An absolute address, such as https://example.com/new. Nothing of the request goes into it except, if you choose, its query.">
            <input id="rt-to" class="input mono" type="url" bind:value={f.to} autocomplete="off" spellcheck="false" autocapitalize="off" placeholder="https://example.com/new" aria-invalid={!!shownGeneral.to} />
          </Field>
          <fieldset class="m-0 min-w-0 border-0 p-0">
            <legend class="label">Status</legend>
            <div class="mt-1 grid gap-1.5 sm:grid-cols-2">
              {#each REDIRECT_CHOICES as c (c.value)}
                <label class="flex items-start gap-2 text-[13.5px]"><input type="radio" name="rt-redirect-status" value={c.value} checked={(f.status || '302') === c.value} onchange={() => (f.status = c.value)} class="mt-0.5" /><span><span class="font-medium">{c.label}</span> <span class="text-muted">{c.hint}</span></span></label>
              {/each}
            </div>
            {#if shownGeneral.status}<p class="field-error">{shownGeneral.status}</p>{/if}
          </fieldset>
          <label class="flex items-start gap-2"><input type="checkbox" bind:checked={f.keep_query} class="mt-0.5" aria-describedby={shownGeneral.keep_query ? 'rt-keep-query-error' : undefined} aria-invalid={!!shownGeneral.keep_query} /> <span>Keep the query string <span class="text-muted">(/old?ref=x goes to the address with ?ref=x added)</span></span></label>
          {#if shownGeneral.keep_query}<p id="rt-keep-query-error" class="field-error">{shownGeneral.keep_query}</p>{/if}
        {:else if f.action === 'redirect_https' || f.action === 'respond'}
          <Field id="rt-status" label="Status" error={shownGeneral.status} hint={f.action === 'redirect_https' ? 'Empty: 308.' : '200 to 599, for example 404, 410 or 503. To send visitors elsewhere, choose “Redirect to a URL”.'}><input id="rt-status" class="input mono" inputmode="numeric" bind:value={f.status} autocomplete="off" aria-invalid={!!shownGeneral.status} /></Field>
        {:else if f.action === 'ai'}
          <p class="flex items-start gap-2 rounded-lg border border-line bg-sunken px-3 py-2.5 text-[13px] text-muted">
            <span>The gateway answers OpenAI's API below the path prefix (<code class="mono">/chat/completions</code>, <code class="mono">/embeddings</code>, <code class="mono">/models</code>, with or without <code class="mono">/v1</code>). The route needs API key, JWT, token introspection or browser-login authentication (Middlewares): callers spend your money. No cache and no compression.</span>
          </p>
          <CheckGroup legend="Models" options={aiModels} bind:selected={() => f.ai_models ?? [], (v) => (f.ai_models = v)} error={aiModelsError}
            hint="None checked: every model of the route's tenant (and models without a tenant)." empty="No models yet. Add them under AI Gateway → Models." />
        {:else if f.action === 'static' || f.action === 'php'}
          <Field id="rt-root" label="Document root" error={shownGeneral.root} hint="Absolute directory as the gateway sees it."><input id="rt-root" class="input mono" bind:value={f.root} autocomplete="off" aria-invalid={!!shownGeneral.root} /></Field>
          <FolderPicker onpick={(p) => (f.root = p)} />
          {#if f.action === 'php'}
            <Field id="rt-fpm" label="PHP-FPM address" error={shownGeneral.fpm} hint="unix:/run/php/fpm.sock or host:port"><input id="rt-fpm" class="input mono" bind:value={f.fpm} autocomplete="off" aria-invalid={!!shownGeneral.fpm} /></Field>
          {/if}
        {/if}
      {:else if section === 'matching'}
        <Field id="rt-prio" label="Priority" error={shownMatch.priority} hint="Higher wins among routes for the same kind of host. Empty: 0."><input id="rt-prio" class="input mono" inputmode="numeric" bind:value={m.priority} autocomplete="off" aria-invalid={!!shownMatch.priority} /></Field>
        <label class="flex items-center gap-2"><input type="checkbox" bind:checked={m.path_exact} /> The path must equal the prefix exactly (no sub-paths)</label>
        <Field id="rt-regex" label="Path expression" error={shownMatch.path_regex} hint="A regular expression the path must also match, such as ^/users/[0-9]+/orders$. Without ^ and $ it may match anywhere in the path."><input id="rt-regex" class="input mono" bind:value={m.path_regex} autocomplete="off" spellcheck="false" aria-invalid={!!shownMatch.path_regex} /></Field>
        <fieldset class="m-0 min-w-0 border-0 p-0">
          <legend class="label">Methods</legend>
          <div class="grid grid-cols-2 gap-1.5 sm:grid-cols-4">
            {#each [...METHODS, ...m.methods.filter((x) => !(METHODS as readonly string[]).includes(x))] as x (x)}
              <label class="flex items-center gap-2"><input type="checkbox" checked={m.methods.includes(x)} onchange={(e) => (m.methods = e.currentTarget.checked ? [...m.methods, x] : m.methods.filter((y) => y !== x))} /><code class="mono">{x}</code></label>
            {/each}
          </div>
          <p class="field-hint">None checked: every method. A request with another method goes on to the next route.</p>
          {#if shownMatch.methods}<p class="field-error">{shownMatch.methods}</p>{/if}
        </fieldset>
        <RowsEditor bind:rows={m.headers} errors={shownMatch} prefix="h" legend="Request headers that must match" hint="Every row must be present: with exactly this value, or with one the regular expression is found in (^ and $ for the whole value). Case counts in values, not in names. Up to 8." addLabel="Add condition" expressions />
        <RowsEditor bind:rows={m.query} errors={shownMatch} prefix="q" legend="Query parameters that must match" hint="Every row must be in the address with exactly this value (/page?v=2). Write them decoded; case counts. Up to 8." addLabel="Add parameter" />
        {#if shownMatch.query}<p class="field-error">{shownMatch.query}</p>{/if}
      {:else if section === 'limits'}
        <p class="text-[13px] text-muted">Requests of this route in flight at once. Over the limit a request waits in the queue; when it is full or the wait runs out it gets 503 with Retry-After. Empty fields come from the protection profile{globalProtection ? ` (document: ${globalProtection})` : ''}.</p>
        <Field id="rt-prot" label="Protection profile" hint="Beats the document's profile for this route. Off: no profile values here.">
          <select id="rt-prot" class="input" bind:value={lim.protection}>
            <option value="">From the document</option>
            {#each PROTECTIONS as p (p)}<option value={p}>{p === 'off' ? 'Off' : p === 'standard' ? 'Standard' : 'Adaptive'}</option>{/each}
          </select>
        </Field>
        <div class="grid gap-3.5 sm:grid-cols-3">
          <Field id="rt-maxif" label="Max in flight" error={shownLimits.max_in_flight} hint="0: no limit."><input id="rt-maxif" class="input mono" inputmode="numeric" bind:value={lim.max_in_flight} placeholder={limitHints.max_in_flight} autocomplete="off" aria-invalid={!!shownLimits.max_in_flight} /></Field>
          <Field id="rt-maxq" label="Queue" error={shownLimits.max_queue} hint="Requests that may wait."><input id="rt-maxq" class="input mono" inputmode="numeric" bind:value={lim.max_queue} placeholder={limitHints.max_queue} autocomplete="off" aria-invalid={!!shownLimits.max_queue} /></Field>
          <Field id="rt-qto" label="Queue timeout (s)" error={shownLimits.queue_timeout} hint="Longest wait."><input id="rt-qto" class="input mono" inputmode="decimal" bind:value={lim.queue_timeout} placeholder="1" autocomplete="off" aria-invalid={!!shownLimits.queue_timeout} /></Field>
        </div>
        <Field id="rt-body" label="Request body size" error={shownLimits.max_body} hint="Largest body of a request to this route, instead of the document's limit. Larger ones get 413. 0 refuses every body.">
          <div class="flex max-w-xs gap-2">
            <input id="rt-body" class="input mono min-w-0 flex-1" inputmode="decimal" bind:value={lim.max_body.value} placeholder={bodyLimit} autocomplete="off" aria-invalid={!!shownLimits.max_body} />
            <select class="input w-24 shrink-0" bind:value={lim.max_body.unit} aria-label="Request body size unit">
              {#each SIZE_UNITS as u (u)}<option value={u}>{u}</option>{/each}
            </select>
          </div>
        </Field>
      {:else if section === 'order' && f.action !== 'redirect_https'}
        <PipelineFields middlewares={liveMiddlewares} route={liveRoute} bind:order={ord.order} bind:disabled={ord.disabled} />
      {:else if section === 'traffic' && forwards}
        <TrafficFields bind:f={tr} errors={shownTraffic} upstreams={upstreamIds.filter((u) => u !== f.upstream)} />
      {:else}
        {#if showAuth && f.action !== 'redirect_https'}
          <ApiAuthFields bind:f={auth} errors={shownAuth} providers={providerList} introspection={introspectionList} oidc={oidcList} ldap={ldapList} moduleOff={apiGwOff} />
        {/if}
        <MiddlewareFields bind:f={mw} errors={shownMw} redirectRoute={f.action === 'redirect_https'} tenant={f.tenant} {hosts} apiKind={auth.kind} defaultSecurity={securityProfileOf(doc.security_headers)} upstreams={upstreamTenants} />
      {/if}
    </div>
    <ErrorBanner message={error} />
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (open = false)} disabled={busy}>Cancel</button>
      <button type="submit" class="btn btn-primary" disabled={busy}>{busy ? 'Saving…' : editing ? 'Save to draft' : 'Add to draft'}</button>
    </div>
  </form>
</Modal>
