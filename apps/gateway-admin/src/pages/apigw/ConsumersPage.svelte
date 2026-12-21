<script lang="ts">
  import { onMount } from 'svelte';
  import DataTable from '../../components/DataTable.svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Field from '../../components/Field.svelte';
  import Icon from '../../components/Icon.svelte';
  import Modal from '../../components/Modal.svelte';
  import PageHeader from '../../components/PageHeader.svelte';
  import SecretReveal from '../../components/SecretReveal.svelte';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import {
    emptyConsumer, emptyKey, fieldErrors, idFromName, KEY_STATE, keyCounts, OVERLAPS, quotaErrors, textProblem, validateConsumer, validateKey,
    type ApiConsumer, type ApiKeyInfo, type ConsumerForm, type Failure, type KeyForm, type KeyPatch,
  } from '../../lib/apigw';
  import {
    emptyQuotaForm, quotaPatch, quotaSummary, quotaToForm, ratePatch, rateSummary, rateToForm, usageFor, validateRate,
    type QuotaForm, type RateForm,
  } from '../../lib/apiquota';
  import QuotaFields from './QuotaFields.svelte';
  import QuotaMeters from './QuotaMeters.svelte';
  import ConsumerBudget from '../aigw/ConsumerBudget.svelte';
  import { modules } from '../../lib/modules.svelte';
  import { ConsumersStore, liveDeps } from '../../lib/apigw.svelte';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import { dateTime, nowSecs, relative } from '../../lib/format';
  import { session } from '../../lib/session.svelte';
  import type { Column } from '../../lib/table';
  import { hasErrors, splitList } from '../../lib/validation';

  const store = new ConsumersStore(liveDeps());
  // Live usage of the open consumer's quotas is read again every 10 s.
  let now = $state(nowSecs());
  onMount(() => {
    void store.loader.run();
    const t = setInterval(() => {
      now = nowSecs();
      if (openId !== null) void store.loadUsage(openId);
    }, 10_000);
    return () => clearInterval(t);
  });
  const canWrite = $derived(session.can('config_write'));

  // ---- the detail drawer ----
  let openId = $state<string | null>(null);
  const selected = $derived(openId === null ? undefined : store.find(openId));
  const usage = $derived(openId === null ? null : usageFor(store.usage, openId));
  let busy = $state(false);

  function show(id: string | null) {
    openId = id;
    now = nowSecs();
    void store.loadUsage(id);
  }

  /** A failure that is not the form's own: conflicts and denials show at the top of the page. */
  function report(f: Failure): void {
    if (f.kind === 'invalid' || f.kind === 'error') toast(f.message, 'error');
  }

  // ---- create / edit ----
  let formOpen = $state(false);
  let editing = $state<ApiConsumer | null>(null);
  let cf = $state<ConsumerForm>(emptyConsumer());
  let idTouched = $state(false);
  let tried = $state(false);
  let server = $state<Record<string, string>>({});
  let formError = $state('');
  const taken = $derived(store.consumers.map((c) => c.id));
  const cErrors = $derived(validateConsumer(cf, taken, editing === null));
  const shownC = $derived({ ...(tried ? cErrors : {}), ...server });
  const cDirty = $derived(formOpen && (cf.name !== (editing?.name ?? '') || cf.tags !== (editing?.tags.join('\n') ?? '') || (!editing && (cf.id !== '' || cf.tenant !== ''))));

  function openCreate() {
    editing = null;
    cf = emptyConsumer();
    idTouched = false;
    tried = false;
    server = {};
    formError = '';
    formOpen = true;
  }
  function openEdit(c: ApiConsumer) {
    editing = c;
    cf = { id: c.id, name: c.name, tenant: store.tenants[c.id] ?? '', tags: c.tags.join('\n'), enabled: c.enabled };
    tried = false;
    server = {};
    formError = '';
    formOpen = true;
  }
  function onName(v: string) {
    cf.name = v;
    if (!editing && !idTouched) cf.id = idFromName(v);
  }
  async function saveConsumer(e: SubmitEvent) {
    e.preventDefault();
    tried = true;
    server = {};
    formError = '';
    if (hasErrors(cErrors)) return;
    busy = true;
    const r = editing ? await store.update(editing.id, { name: cf.name.trim(), tags: splitList(cf.tags) }) : await store.create(cf);
    busy = false;
    if (r.ok) {
      formOpen = false;
      toast(editing ? `Consumer ${cf.id} saved.` : `Consumer ${cf.id} created.`);
      if (!editing) show(cf.id);
      return;
    }
    if (r.failure.kind === 'invalid') {
      const { errors, rest } = fieldErrors(r.failure.problems, ['id', 'name', 'tenant', 'tags']);
      server = errors;
      formError = rest.length ? rest.map((p) => (p.path ? `${p.path}: ${p.message}` : p.message)).join(' ') : '';
    } else if (r.failure.kind === 'error') formError = r.failure.message;
    else formOpen = false;
  }

  async function toggleEnabled(c: ApiConsumer) {
    if (c.enabled && !(await confirmAction({ title: `Disable ${c.id}?`, message: 'Every key and token of this consumer is refused until it is enabled again (401 / 403).', confirmLabel: 'Disable', danger: true }))) return;
    busy = true;
    const r = await store.setEnabled(c, !c.enabled);
    busy = false;
    if (r.ok) toast(`Consumer ${c.id} ${c.enabled ? 'disabled' : 'enabled'}.`);
    else report(r.failure);
  }
  async function removeConsumer(c: ApiConsumer) {
    const keys = c.api_keys.filter((k) => k.state === 'active').length;
    if (!(await confirmAction({ title: `Delete consumer ${c.id}?`, message: `The consumer and all its keys${keys ? ` (${keys} active)` : ''} are removed in a new configuration version. Callers using them get 401.`, confirmLabel: 'Delete consumer', danger: true }))) return;
    busy = true;
    const r = await store.remove(c);
    busy = false;
    if (r.ok) {
      show(null);
      toast(`Consumer ${c.id} deleted.`);
    } else report(r.failure);
  }

  // ---- keys ----
  let keyOpen = $state(false);
  let kf = $state<KeyForm>(emptyKey());
  let kTried = $state(false);
  let kServer = $state<Record<string, string>>({});
  let kError = $state('');
  const kErrors = $derived(selected ? validateKey(kf, nowSecs(), selected.api_keys.length) : {});
  const shownK = $derived({ ...(kTried ? kErrors : {}), ...kServer });
  const minDate = $derived(new Date(Date.now() + 86_400_000).toISOString().slice(0, 10));

  function openIssue() {
    kf = emptyKey();
    kTried = false;
    kServer = {};
    kError = '';
    keyOpen = true;
  }
  async function issue(e: SubmitEvent) {
    e.preventDefault();
    kTried = true;
    kServer = {};
    kError = '';
    if (!selected || hasErrors(kErrors)) return;
    busy = true;
    const r = await store.issue(selected, kf, nowSecs());
    busy = false;
    if (r.ok) {
      keyOpen = false;
      return;
    }
    if (r.failure.kind === 'invalid') {
      const { errors, rest } = fieldErrors(r.failure.problems, ['scopes', 'label', 'expires_at']);
      kServer = { ...errors, ...(errors.expires_at ? { date: errors.expires_at } : {}) };
      kError = rest.map((p) => p.message).join(' ');
    } else if (r.failure.kind === 'error') kError = r.failure.message;
    else keyOpen = false;
  }

  let rotating = $state<ApiKeyInfo | null>(null);
  let overlap = $state(86_400);
  async function rotate(e: SubmitEvent) {
    e.preventDefault();
    if (!selected || !rotating) return;
    busy = true;
    const r = await store.rotate(selected, rotating.id, overlap);
    busy = false;
    rotating = null;
    if (!r.ok) report(r.failure);
  }
  async function revoke(c: ApiConsumer, k: ApiKeyInfo) {
    if (!(await confirmAction({ title: `Revoke key ${k.prefix}?`, message: `Requests with this key are refused (401) as soon as the new configuration version is applied. This cannot be undone; issue a new key instead.`, confirmLabel: 'Revoke key', danger: true }))) return;
    busy = true;
    const r = await store.revoke(c, k.id);
    busy = false;
    if (r.ok) toast(`Key ${k.prefix} revoked.`);
    else report(r.failure);
  }

  // ---- quota and rate limit of a consumer ----
  let limitsOpen = $state(false);
  let qf = $state<QuotaForm>(emptyQuotaForm());
  let rf = $state<RateForm>(rateToForm(null));
  let lTried = $state(false);
  let lServer = $state<Record<string, string>>({});
  let lError = $state('');
  let lOpened = $state('');
  const lErrors = $derived<Record<string, string>>({ ...quotaErrors(qf), ...Object.fromEntries(Object.entries(validateRate(rf)).map(([k, v]) => [`rate_${k}`, v])) });
  const shownL = $derived<Record<string, string>>({ ...(lTried ? lErrors : {}), ...lServer });
  const lDirty = $derived(limitsOpen && JSON.stringify([qf, rf]) !== lOpened);

  function openLimits(c: ApiConsumer) {
    qf = quotaToForm(c.quota);
    rf = rateToForm(c.rate_limit);
    lOpened = JSON.stringify([qf, rf]);
    lTried = false;
    lServer = {};
    lError = '';
    limitsOpen = true;
  }
  /** The gateway's problems with `quota.per_day`, `rate_limit.burst`, ... as this form's fields. */
  function limitErrors(problems: { path: string; message: string }[]): { errors: Record<string, string>; rest: string } {
    const errors: Record<string, string> = {};
    const rest: string[] = [];
    for (const p of problems) {
      const q = /(?:^|\.)quota\.per_(minute|hour|day|month)$/.exec(p.path);
      const r = /(?:^|\.)rate_limit\.(average|burst|period_seconds)$/.exec(p.path);
      if (q) errors[`quota_${q[1]}`] = p.message;
      else if (r) errors[`rate_${r[1] === 'period_seconds' ? 'period' : r[1]}`] = p.message;
      else rest.push(p.path ? `${p.path}: ${p.message}` : p.message);
    }
    return { errors, rest: rest.join(' ') };
  }
  async function saveLimits(e: SubmitEvent) {
    e.preventDefault();
    lTried = true;
    lServer = {};
    lError = '';
    if (!selected || hasErrors(lErrors)) return;
    const quota = quotaPatch(selected.quota, qf);
    const rate_limit = ratePatch(selected.rate_limit, rf);
    if (quota === undefined && rate_limit === undefined) {
      limitsOpen = false;
      return;
    }
    busy = true;
    const r = await store.updateLimits(selected, { ...(quota !== undefined ? { quota } : {}), ...(rate_limit !== undefined ? { rate_limit } : {}) });
    busy = false;
    if (r.ok) {
      limitsOpen = false;
      toast(`Limits of ${selected.id} saved.`);
    } else if (r.failure.kind === 'invalid') {
      const { errors, rest } = limitErrors(r.failure.problems);
      lServer = errors;
      lError = rest;
    } else if (r.failure.kind === 'error') lError = r.failure.message;
    else limitsOpen = false;
  }

  // ---- a key's quota and label ----
  let keyEdit = $state<ApiKeyInfo | null>(null);
  let kqf = $state<QuotaForm>(emptyQuotaForm());
  let klabel = $state('');
  let keTried = $state(false);
  let keServer = $state<Record<string, string>>({});
  let keError = $state('');
  const keErrors = $derived<Record<string, string>>({ ...quotaErrors(kqf), ...(klabel.trim() !== '' && textProblem(klabel.trim()) ? { label: textProblem(klabel.trim()) as string } : {}) });
  const shownKe = $derived<Record<string, string>>({ ...(keTried ? keErrors : {}), ...keServer });

  function openKeyEdit(k: ApiKeyInfo) {
    kqf = quotaToForm(k.quota);
    klabel = k.label ?? '';
    keTried = false;
    keServer = {};
    keError = '';
    keyEdit = k;
  }
  async function saveKey(e: SubmitEvent) {
    e.preventDefault();
    keTried = true;
    keServer = {};
    keError = '';
    if (!selected || !keyEdit || hasErrors(keErrors)) return;
    const k = keyEdit;
    const patch: KeyPatch = {};
    const quota = quotaPatch(k.quota, kqf);
    if (quota !== undefined) patch.quota = quota;
    if (klabel.trim() !== (k.label ?? '')) patch.label = klabel.trim() || null;
    if (Object.keys(patch).length === 0) {
      keyEdit = null;
      return;
    }
    busy = true;
    const r = await store.updateKey(selected, k.id, patch);
    busy = false;
    if (r.ok) {
      keyEdit = null;
      toast(`Key ${k.prefix} saved.`);
    } else if (r.failure.kind === 'invalid') {
      const { errors, rest } = limitErrors(r.failure.problems);
      const { errors: fe } = fieldErrors(r.failure.problems, ['label']);
      keServer = { ...errors, ...fe };
      keError = fe.label ? '' : rest;
    } else if (r.failure.kind === 'error') keError = r.failure.message;
    else keyEdit = null;
  }

  const cols: Column<ApiConsumer>[] = [
    { id: 'name', label: 'Consumer', sort: (c) => c.name.toLowerCase() },
    { id: 'tenant', label: 'Tenant', sort: (c) => store.tenants[c.id] ?? '', class: 'hidden md:table-cell' },
    { id: 'tags', label: 'Tags', class: 'hidden lg:table-cell' },
    { id: 'keys', label: 'Keys', sort: (c) => c.api_keys.filter((k) => k.state === 'active').length, class: 'hidden sm:table-cell' },
    { id: 'state', label: 'State', sort: (c) => (c.enabled ? 0 : 1) },
    { id: 'actions', label: '', end: true },
  ];
</script>

<PageHeader title="Consumers" crumbs={[{ label: 'API Gateway', href: '#/api-gateway/consumers' }]}
  description="Applications and partners that call your APIs. Routes with API key or JWT authentication accept their credentials.">
  {#snippet actions()}
    <button class="btn btn-sm" onclick={() => store.reload()} disabled={store.loader.loading}><Icon name="refresh" class="size-3.5" />Reload</button>
    {#if canWrite}<button class="btn btn-sm btn-primary" onclick={openCreate}><Icon name="plus" class="size-3.5" />New consumer</button>{/if}
  {/snippet}
</PageHeader>

<div class="flex flex-col gap-4">
  {#if store.conflict}
    <div class="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="alert">
      <span><strong>The configuration changed.</strong> {store.conflict}</span>
      <button class="btn btn-sm" onclick={() => (store.conflict = '')}>Dismiss</button>
    </div>
  {/if}
  {#if store.denied}
    <div class="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-bad/25 bg-bad-soft px-3 py-2.5 text-bad" role="alert">
      <span>{store.denied}</span>
      <button class="btn btn-sm" onclick={() => (store.denied = '')}>Dismiss</button>
    </div>
  {/if}
  {#if !canWrite && store.loader.data}
    <p class="rounded-lg border border-line bg-sunken px-3 py-2.5 text-muted">Your account can view consumers. Creating consumers and issuing, rotating or revoking keys needs the configuration permission (owners, administrators and operators).</p>
  {/if}

  <DataTable label="Consumers" rows={store.consumers} columns={cols} key={(c) => c.id} text={(c) => `${c.name} ${c.id} ${c.tags.join(' ')} ${store.tenants[c.id] ?? ''}`} searchPlaceholder="Search consumers…"
    loading={store.loader.loading && !store.loader.data} error={store.loader.data ? '' : store.loader.message} onretry={() => store.loader.run()}
    empty={{ icon: 'users', title: 'No consumers yet', text: canWrite ? 'Create a consumer for each application or partner, then issue it an API key.' : 'An operator or administrator creates consumers and their keys.' }}>
    {#snippet cell(c, col)}
      {#if col.id === 'name'}
        <button type="button" class="block max-w-full min-w-0 text-left" onclick={() => show(c.id)}>
          <span class="block truncate font-medium text-fg hover:underline">{c.name}</span>
          <span class="mono block truncate text-faint">{c.id}</span>
        </button>
      {:else if col.id === 'tenant'}{#if store.tenants[c.id]}<span class="mono">{store.tenants[c.id]}</span>{:else}<span class="text-faint">Any</span>{/if}
      {:else if col.id === 'tags'}{#each c.tags as t (t)}<span class="chip mr-1 font-mono">{t}</span>{:else}<span class="text-faint">—</span>{/each}
      {:else if col.id === 'keys'}<span class="text-muted">{keyCounts(c.api_keys)}</span>
      {:else if col.id === 'state'}<StatusBadge tone={c.enabled ? 'ok' : 'neutral'} text={c.enabled ? 'Enabled' : 'Disabled'} />
      {:else}<button class="btn btn-sm" onclick={() => show(c.id)} aria-label="Details of {c.id}">Details</button>{/if}
    {/snippet}
  </DataTable>
</div>

<!-- Details of one consumer: facts, keys and the actions on them. -->
<Modal bind:open={() => openId !== null, (v) => { if (!v) show(null); }} size="drawer" title={selected?.name ?? openId ?? ''} description={selected ? `Consumer ${selected.id}` : undefined}>
  {#if !selected}
    <p class="text-muted">This consumer no longer exists. It may have been deleted meanwhile.</p>
  {:else}
    {const c = $derived(selected)}
    <div class="flex flex-col gap-5">
      <dl class="facts">
        <dt>Id</dt><dd class="mono">{c.id}</dd>
        <dt>State</dt><dd><StatusBadge tone={c.enabled ? 'ok' : 'neutral'} text={c.enabled ? 'Enabled' : 'Disabled'} /></dd>
        <dt>Tenant</dt><dd>{#if store.tenants[c.id]}<span class="mono">{store.tenants[c.id]}</span>{:else}<span class="text-muted">Any tenant's routes</span>{/if}</dd>
        <dt>Tags</dt><dd>{#each c.tags as t (t)}<span class="chip mr-1 font-mono">{t}</span>{:else}<span class="text-faint">None</span>{/each}</dd>
        <dt>JWT subjects</dt>
        <dd>{#each c.jwt_subjects as s (`${s.provider}/${s.subject}`)}<span class="mono block">{s.provider}: {s.subject}</span>{:else}<span class="text-faint">None</span>{/each}</dd>
      </dl>
      {#if canWrite}
        <div class="flex flex-wrap gap-2">
          <button class="btn btn-sm" onclick={() => openEdit(c)} disabled={busy}>Edit</button>
          <button class="btn btn-sm" onclick={() => toggleEnabled(c)} disabled={busy}>{c.enabled ? 'Disable' : 'Enable'}</button>
          <button class="btn btn-sm btn-danger ml-auto" onclick={() => removeConsumer(c)} disabled={busy}><Icon name="trash" class="size-3.5" />Delete</button>
        </div>
      {/if}

      <section aria-labelledby="cons-limits" class="flex flex-col gap-2.5">
        <div class="flex items-center justify-between gap-3">
          <h3 id="cons-limits" class="h2">Quota and rate limit</h3>
          {#if canWrite}<button class="btn btn-sm" onclick={() => openLimits(c)} disabled={busy}>Edit limits</button>{/if}
        </div>
        <dl class="facts">
          <dt>Quota</dt><dd>{#if c.quota}<span class="mono">{quotaSummary(c.quota)}</span>{:else}<span class="text-faint">None: unlimited</span>{/if}</dd>
          <dt>Rate limit</dt><dd>{#if c.rate_limit}<span class="mono">{rateSummary(c.rate_limit)}</span>{:else}<span class="text-faint">None</span>{/if}</dd>
        </dl>
        {#if c.quota}
          {#if usage && usage.consumer.length}
            <QuotaMeters windows={usage.consumer} {now} label="Quota of {c.id}" />
          {:else if store.usageError}
            <p class="text-[13px] text-muted" role="status">Usage unavailable: {store.usageError}</p>
          {:else}
            <p class="text-[13px] text-faint" role="status">Reading usage…</p>
          {/if}
        {/if}
        {#if usage && usage.routes.length}
          <div class="flex flex-col gap-2">
            <p class="text-[13px] text-muted">Routes with their own quota (counted instead of the consumer's and keys' quotas there):</p>
            {#each usage.routes as r (r.route)}
              <div class="rounded-lg border border-line px-3 py-2">
                <p class="mono mb-1.5 text-[13px] text-fg">{r.route}</p>
                <QuotaMeters windows={r.windows} {now} label="Quota of route {r.route} for {c.id}" />
              </div>
            {/each}
          </div>
        {/if}
      </section>

      {#if !modules.hidden.some((h) => h.module.id === 'ai_gateway')}<ConsumerBudget consumer={c.id} />{/if}

      <section aria-labelledby="cons-keys">
        <div class="mb-2 flex items-center justify-between gap-3">
          <h3 id="cons-keys" class="h2">API keys <span class="font-normal text-muted">({c.api_keys.length} of 16)</span></h3>
          {#if canWrite}<button class="btn btn-sm btn-primary" onclick={openIssue} disabled={busy || c.api_keys.length >= 16}><Icon name="key" class="size-3.5" />Issue key</button>{/if}
        </div>
        {#if c.api_keys.length === 0}
          <p class="rounded-lg border border-line bg-sunken px-3 py-2.5 text-muted">No keys. {canWrite ? 'Issue one to let this consumer call routes protected by API keys.' : ''}</p>
        {:else}
          <ul class="divide-y divide-line rounded-lg border border-line">
            {#each [...c.api_keys].reverse() as k (k.id)}
              <li class="flex flex-col gap-1.5 px-3 py-2.5">
                <div class="flex flex-wrap items-center justify-between gap-2">
                  <span class="mono min-w-0 truncate text-fg" title="Key prefix: the key starts with this">{k.prefix}…</span>
                  <StatusBadge tone={KEY_STATE[k.state].tone} text={KEY_STATE[k.state].text} />
                </div>
                {#if k.label}<p class="text-fg">{k.label}</p>{/if}
                <div class="flex flex-wrap gap-1">{#each k.scopes as s (s)}<span class="chip font-mono">{s}</span>{:else}<span class="text-[13px] text-faint">No scopes</span>{/each}</div>
                {#if k.quota}
                  <p class="text-[13px] text-muted">Quota <span class="mono text-fg">{quotaSummary(k.quota)}</span></p>
                  {#if k.state === 'active' && usage?.keys[k.id]?.length}<QuotaMeters windows={usage.keys[k.id] ?? []} {now} label="Quota of key {k.prefix}" />{/if}
                {/if}
                <p class="text-[13px] text-muted">
                  Issued {dateTime(k.created_at)} ·
                  {#if k.state === 'revoked'}revoked{:else if k.expires_at}{k.state === 'active' ? 'ends' : 'ended'} <span title={dateTime(k.expires_at)}>{relative(k.expires_at)}</span>{:else}no end date{/if}
                </p>
                {#if canWrite && k.state === 'active'}
                  <div class="flex flex-wrap gap-2">
                    <button class="btn btn-sm" onclick={() => openKeyEdit(k)} disabled={busy}>Quota and label</button>
                    <button class="btn btn-sm" onclick={() => ((overlap = 86_400), (rotating = k))} disabled={busy || c.api_keys.length >= 16}>Rotate</button>
                    <button class="btn btn-sm btn-danger" onclick={() => revoke(c, k)} disabled={busy}>Revoke</button>
                  </div>
                {/if}
              </li>
            {/each}
          </ul>
        {/if}
      </section>
    </div>
  {/if}
</Modal>

<Modal bind:open={formOpen} dirty={cDirty} title={editing ? `Edit ${editing.id}` : 'New consumer'} description="Saved as a new configuration version right away.">
  <form class="flex flex-col gap-3.5" onsubmit={saveConsumer} novalidate>
    <Field id="cons-name" label="Name" error={shownC.name} hint="Who calls: an application, a partner or a team.">
      <input id="cons-name" class="input" value={cf.name} oninput={(e) => onName(e.currentTarget.value)} maxlength="128" autocomplete="off" aria-invalid={!!shownC.name} />
    </Field>
    <Field id="cons-id" label="Id" error={shownC.id} hint={editing ? 'The id cannot change.' : 'Sent upstream in the consumer header. a-z, 0-9, ".", "_" or "-".'}>
      <input id="cons-id" class="input mono" bind:value={cf.id} oninput={() => (idTouched = true)} disabled={!!editing} maxlength="128" autocomplete="off" spellcheck="false" aria-invalid={!!shownC.id} />
    </Field>
    <Field id="cons-tenant" label="Tenant" error={shownC.tenant} hint={editing ? 'The tenant cannot change.' : 'Optional. Its keys then work only on routes of this tenant; empty: any route with API key or JWT authentication.'}>
      <input id="cons-tenant" class="input mono" bind:value={cf.tenant} disabled={!!editing} autocomplete="off" spellcheck="false" aria-invalid={!!shownC.tenant} />
    </Field>
    <Field id="cons-tags" label="Tags" error={shownC.tags} hint="Optional, one per line or separated by commas (partner, internal). Up to 16.">
      <textarea id="cons-tags" class="input mono h-16" bind:value={cf.tags} spellcheck="false" autocapitalize="off" aria-invalid={!!shownC.tags}></textarea>
    </Field>
    {#if !editing}<label class="flex items-center gap-2"><input type="checkbox" bind:checked={cf.enabled} /> Enabled (a disabled consumer's keys are refused)</label>{/if}
    <ErrorBanner message={formError} />
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (formOpen = false)} disabled={busy}>Cancel</button>
      <button type="submit" class="btn btn-primary" disabled={busy}>{busy ? 'Saving…' : editing ? 'Save' : 'Create consumer'}</button>
    </div>
  </form>
</Modal>

<Modal bind:open={keyOpen} title="Issue an API key" description={selected ? `For ${selected.name} (${selected.id}). The key is shown once.` : undefined}>
  <form class="flex flex-col gap-3.5" onsubmit={issue} novalidate>
    {#if shownK.form}<p class="field-error" role="alert">{shownK.form}</p>{/if}
    <Field id="key-label" label="Label" error={shownK.label} hint="Optional: where the key is used (production, CI).">
      <input id="key-label" class="input" bind:value={kf.label} maxlength="128" autocomplete="off" aria-invalid={!!shownK.label} />
    </Field>
    <Field id="key-scopes" label="Scopes" error={shownK.scopes} hint="One per line or separated by commas (orders:read). A route that requires scopes accepts only keys with all of them.">
      <textarea id="key-scopes" class="input mono h-20" bind:value={kf.scopes} spellcheck="false" autocapitalize="off" aria-invalid={!!shownK.scopes}></textarea>
    </Field>
    <div class="grid gap-3.5 sm:grid-cols-2">
      <Field id="key-expiry" label="Expires">
        <select id="key-expiry" class="input" bind:value={kf.expiry}>
          <option value="30">In 30 days</option>
          <option value="90">In 90 days</option>
          <option value="365">In a year</option>
          <option value="custom">On a date…</option>
          <option value="never">Never (until revoked)</option>
        </select>
      </Field>
      {#if kf.expiry === 'custom'}
        <Field id="key-date" label="End date" error={shownK.date}>
          <input id="key-date" class="input" type="date" min={minDate} bind:value={kf.date} aria-invalid={!!shownK.date} />
        </Field>
      {/if}
    </div>
    <details class="rounded-lg border border-line px-3 py-2">
      <summary class="cursor-pointer font-medium">Quota for this key <span class="font-normal text-muted">(optional)</span></summary>
      <div class="mt-3 flex flex-col gap-2">
        <p class="text-xs text-muted">Counted besides the consumer's own quota: a request must fit both.</p>
        {#if kf.quota}<QuotaFields bind:f={kf.quota} errors={shownK} id="key-quota" />{/if}
      </div>
    </details>
    <ErrorBanner message={kError} />
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (keyOpen = false)} disabled={busy}>Cancel</button>
      <button type="submit" class="btn btn-primary" disabled={busy}>{busy ? 'Issuing…' : 'Issue key'}</button>
    </div>
  </form>
</Modal>

<Modal bind:open={() => rotating !== null, (v) => { if (!v) rotating = null; }} title="Rotate key {rotating?.prefix ?? ''}…" description="Issues a new key with the same scopes and label. The new key is shown once.">
  <form class="flex flex-col gap-3.5" onsubmit={rotate} novalidate>
    <Field id="rot-overlap" label="Old key keeps working for" hint="Time to roll the new key out. It never works longer than it would have.">
      <select id="rot-overlap" class="input" bind:value={overlap}>
        {#each OVERLAPS as o (o.seconds)}<option value={o.seconds}>{o.label}</option>{/each}
      </select>
    </Field>
    {#if overlap === 0}<p class="field-error" role="alert">The old key is revoked at once: callers still using it get 401.</p>{/if}
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (rotating = null)} disabled={busy}>Cancel</button>
      <button type="submit" class="btn btn-primary" disabled={busy}>{busy ? 'Rotating…' : 'Rotate key'}</button>
    </div>
  </form>
</Modal>

<Modal bind:open={limitsOpen} dirty={lDirty} size="lg" title="Limits of {selected?.id ?? ''}" description="Saved as a new configuration version right away. Live counters keep their state.">
  <form class="flex flex-col gap-4" onsubmit={saveLimits} novalidate>
    <fieldset class="m-0 flex min-w-0 flex-col gap-2.5 border-0 p-0">
      <legend class="label">Quota over all of the consumer's keys and tokens</legend>
      <QuotaFields bind:f={qf} errors={shownL} id="cons-quota" />
    </fieldset>
    <fieldset class="m-0 flex min-w-0 flex-col gap-2.5 border-0 p-0">
      <legend class="sr-only">Rate limit</legend>
      <label class="flex items-center gap-2 font-medium"><input type="checkbox" bind:checked={rf.on} /> Rate limit this consumer on every route it calls</label>
      {#if rf.on}
        <div class="grid gap-3 sm:grid-cols-3">
          <Field id="cons-rl-avg" label="Requests per period" error={shownL.rate_average}><input id="cons-rl-avg" class="input mono" inputmode="numeric" bind:value={rf.average} autocomplete="off" aria-invalid={!!shownL.rate_average} /></Field>
          <Field id="cons-rl-burst" label="Burst" error={shownL.rate_burst} hint="Largest short spike."><input id="cons-rl-burst" class="input mono" inputmode="numeric" bind:value={rf.burst} autocomplete="off" aria-invalid={!!shownL.rate_burst} /></Field>
          <Field id="cons-rl-per" label="Period (seconds)" error={shownL.rate_period} hint="Empty: 1."><input id="cons-rl-per" class="input mono" inputmode="numeric" bind:value={rf.period} autocomplete="off" aria-invalid={!!shownL.rate_period} /></Field>
        </div>
        <p class="text-xs text-muted">Token bucket shared by all of the consumer's keys and tokens; excess requests get 429 with Retry-After.</p>
      {/if}
    </fieldset>
    <ErrorBanner message={lError} />
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (limitsOpen = false)} disabled={busy}>Cancel</button>
      <button type="submit" class="btn btn-primary" disabled={busy}>{busy ? 'Saving…' : 'Save limits'}</button>
    </div>
  </form>
</Modal>

<Modal bind:open={() => keyEdit !== null, (v) => { if (!v) keyEdit = null; }} title="Key {keyEdit?.prefix ?? ''}…" description="Quota and label. Saved as a new configuration version right away.">
  <form class="flex flex-col gap-3.5" onsubmit={saveKey} novalidate>
    <Field id="ke-label" label="Label" error={shownKe.label} hint="Optional: where the key is used. Empty removes it.">
      <input id="ke-label" class="input" bind:value={klabel} maxlength="128" autocomplete="off" aria-invalid={!!shownKe.label} />
    </Field>
    <fieldset class="m-0 flex min-w-0 flex-col gap-2.5 border-0 p-0">
      <legend class="label">Quota of this key</legend>
      <QuotaFields bind:f={kqf} errors={shownKe} id="ke-quota" />
      <p class="text-xs text-muted">Counted besides the consumer's quota. All windows empty removes the key's quota.</p>
    </fieldset>
    <ErrorBanner message={keError} />
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (keyEdit = null)} disabled={busy}>Cancel</button>
      <button type="submit" class="btn btn-primary" disabled={busy}>{busy ? 'Saving…' : 'Save key'}</button>
    </div>
  </form>
</Modal>

<!-- The secret exists only here: closing forgets it, and it is never shown again. -->
<Modal bind:open={() => store.secret !== null, (v) => { if (!v) store.closeSecret(); }} dismissable={false} title={store.secret?.replaces ? 'Key rotated' : 'API key issued'}
  description="Copy the key now. Only its hash is kept, so it cannot be shown again.">
  {#if store.secret}
    {const s = $derived(store.secret)}
    <div class="flex flex-col gap-3.5">
      <p class="flex items-start gap-2 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="alert">
        <Icon name="alert" class="mt-0.5 size-4 text-warn" />
        <span>This is the only time the key is shown. Store it in the caller's secret store before you close this dialog; if it is lost, rotate the key.</span>
      </p>
      <SecretReveal id="apikey-value" label="API key for {s.consumer}" value={s.key} what="API key" copyLabel="Copy key" />
      <dl class="facts">
        <dt>Key id</dt><dd class="mono">{s.id}</dd>
        <dt>Scopes</dt><dd>{#each s.scopes as x (x)}<span class="chip mr-1 font-mono">{x}</span>{:else}<span class="text-faint">None</span>{/each}</dd>
        {#if s.replaces}<dt>Old key</dt><dd><span class="mono">{s.replaces}</span> {s.old_ends_at ? `works until ${dateTime(s.old_ends_at)}` : 'revoked now'}</dd>{/if}
        {#if !s.replaces}<dt>Expires</dt><dd>{s.expires_at ? dateTime(s.expires_at) : 'Never (until revoked)'}</dd>{/if}
      </dl>
      <p class="text-[13px] text-muted">Send it as <code class="mono">Authorization: Bearer &lt;key&gt;</code> or <code class="mono">X-API-Key: &lt;key&gt;</code>, unless the route names another header.</p>
      <div class="flex justify-end"><button class="btn btn-primary" onclick={() => store.closeSecret()}>I have stored the key</button></div>
    </div>
  {/if}
</Modal>
