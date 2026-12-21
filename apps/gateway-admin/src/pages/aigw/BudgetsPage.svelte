<script lang="ts">
  import { onMount } from 'svelte';
  import DataTable from '../../components/DataTable.svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Field from '../../components/Field.svelte';
  import Icon from '../../components/Icon.svelte';
  import Modal from '../../components/Modal.svelte';
  import PageHeader from '../../components/PageHeader.svelte';
  import {
    BUDGET_SCOPES, budgetSummary, budgetToForm, entryErrors, formToBudget, problemsText, subjectsOf, validateBudget,
    type AiBudget, type BudgetForm, type BudgetScope,
  } from '../../lib/aigw';
  import { AiStore, liveAiDeps } from '../../lib/aigw.svelte';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import { nowSecs } from '../../lib/format';
  import { Loader } from '../../lib/loader.svelte';
  import { router } from '../../lib/router.svelte';
  import { session } from '../../lib/session.svelte';
  import type { Column } from '../../lib/table';
  import { hasErrors } from '../../lib/validation';
  import BudgetMeters from './BudgetMeters.svelte';
  import ChangeBanners from './ChangeBanners.svelte';

  // Spend and token limits per consumer, API key or tenant (UTC day and month), with what is
  // used now. Every budget that applies to a call must have room; calls reserve before they run.
  const deps = liveAiDeps();
  const store = new AiStore(deps);
  const live = new Loader(() => deps.budgets(null));
  const doc = new Loader(() => deps.config());
  onMount(() => {
    void store.loader.run();
    void live.run();
    void doc.run();
    const t = setInterval(() => void live.run(true), 15_000);
    return () => clearInterval(t);
  });
  const canWrite = $derived(session.can('config_write'));
  const subjects = $derived(subjectsOf(doc.data?.document));
  const consumer = $derived(router.query.get('consumer') ?? '');
  const rows = $derived(consumer ? store.budgets.filter((b) => b.scope === 'consumer' && b.subject === consumer) : store.budgets);
  const useOf = (id: string) => live.data?.budgets.find((b) => b.id === id);
  const now = $derived(live.data?.now_unix ?? nowSecs());
  const currency = $derived(live.data?.currency ?? store.currency);

  function clearFilter() {
    history.replaceState(null, '', '#/ai-gateway/budgets');
    router.query = new URLSearchParams();
  }

  let open = $state(false);
  let editing = $state<AiBudget | null>(null);
  let f = $state<BudgetForm>(budgetToForm(null));
  let opened = $state('');
  let tried = $state(false);
  let server = $state<Record<string, string>>({});
  let formError = $state('');
  let busy = $state(false);
  const errors = $derived(validateBudget(f, store.section, subjects, editing?.id ?? null));
  const shown = $derived<Record<string, string>>({ ...(tried ? errors : {}), ...server });
  const err = (k: string) => shown[k] ?? '';
  const dirty = $derived(open && JSON.stringify(f) !== opened);

  function edit(b: AiBudget | null, preset?: { scope: BudgetScope; subject: string }) {
    editing = b;
    f = budgetToForm(b, preset);
    opened = JSON.stringify(f);
    tried = false;
    server = {};
    formError = '';
    open = true;
  }
  async function save(e: SubmitEvent) {
    e.preventDefault();
    tried = true;
    server = {};
    formError = '';
    if (hasErrors(errors)) return;
    busy = true;
    const b = formToBudget(f);
    const index = editing ? store.budgets.findIndex((x) => x.id === editing?.id) : store.budgets.length;
    const r = await store.saveBudget(b);
    busy = false;
    if (r.ok) {
      open = false;
      toast(`Budget ${b.id} saved as configuration version ${r.value}.`);
      void live.run(true);
      return;
    }
    if (r.failure.kind === 'invalid') {
      const { errors: fe, rest } = entryErrors(r.failure.problems, 'budgets', index);
      server = { ...fe, ...(fe[''] ? { limits: fe[''] } : {}) };
      formError = rest.length ? `The gateway refused the configuration: ${problemsText(rest)}` : '';
    } else if (r.failure.kind === 'error') formError = r.failure.message;
    else open = false;
  }
  async function remove(b: AiBudget) {
    if (!(await confirmAction({ title: `Remove budget ${b.id}?`, message: `Calls of ${b.scope} ${b.subject} are then no longer limited by it. Spend already counted stays in the gateway's state.`, confirmLabel: 'Remove budget', danger: true }))) return;
    busy = true;
    const r = await store.removeBudget(b.id);
    busy = false;
    if (r.ok) {
      toast(`Budget ${b.id} removed.`);
      void live.run(true);
    } else if (r.failure.kind === 'invalid' || r.failure.kind === 'error') toast(r.failure.message, 'error');
  }

  const scopeLabel = (s: string) => BUDGET_SCOPES.find((x) => x.id === s)?.label ?? s;
  const subjectText = (b: AiBudget) => {
    if (b.scope === 'consumer') return subjects.consumers.find((c) => c.id === b.subject)?.name || '';
    if (b.scope === 'key') {
      const k = subjects.keys.find((x) => x.id === b.subject);
      return k ? `of ${k.consumer}${k.label ? ` · ${k.label}` : ''}` : '';
    }
    return '';
  };
  const cols: Column<AiBudget>[] = [
    { id: 'id', label: 'Budget', sort: (b) => b.id },
    { id: 'subject', label: 'Applies to', sort: (b) => `${b.scope} ${b.subject}` },
    { id: 'use', label: 'Used now' },
    { id: 'actions', label: '', end: true },
  ];
</script>

<PageHeader title="Budgets" crumbs={[{ label: 'AI Gateway', href: '#/ai-gateway/overview' }]}
  description="Daily and monthly limits on estimated spend and tokens for a consumer, an API key or a tenant. A call without room is answered 429 until the window resets.">
  {#snippet actions()}
    <button class="btn btn-sm" onclick={() => { void store.reload(); void live.run(true); }} disabled={store.loader.loading}><Icon name="refresh" class="size-3.5" />Reload</button>
    {#if canWrite}<button class="btn btn-sm btn-primary" onclick={() => edit(null, consumer ? { scope: 'consumer', subject: consumer } : undefined)}><Icon name="plus" class="size-3.5" />Add budget</button>{/if}
  {/snippet}
</PageHeader>

<div class="flex flex-col gap-4">
  <ChangeBanners {store} />
  {#if consumer}
    <div class="flex flex-wrap items-center gap-2 text-[14px]">
      <span class="text-muted">Showing the budget of consumer</span><span class="chip font-mono">{consumer}</span>
      <button class="btn btn-sm" onclick={clearFilter}>Show all budgets</button>
      <a class="btn btn-sm" href="#/ai-gateway/usage?group_by=model&consumer={encodeURIComponent(consumer)}">Usage of {consumer}</a>
    </div>
  {/if}
  {#if live.error}<p class="rounded-lg border border-line bg-sunken px-3 py-2.5 text-muted" role="status">Live usage unavailable: {live.message}</p>{/if}

  <DataTable label="AI budgets" {rows} columns={cols} key={(b) => b.id} text={(b) => `${b.id} ${b.scope} ${b.subject}`} searchPlaceholder="Search budgets…"
    loading={store.loader.loading && !store.loader.data} error={store.loader.data ? '' : store.loader.message} onretry={() => store.loader.run()}
    empty={consumer
      ? { icon: 'wallet', title: `No budget for ${consumer}`, text: canWrite ? 'Add one to limit what this consumer can spend per day or month.' : 'Its calls are not limited by an AI budget.' }
      : { icon: 'wallet', title: 'No budgets', text: 'Without budgets AI calls are limited only by API quotas and rate limits. Add a budget to cap spend or tokens per consumer, key or tenant.' }}>
    {#snippet cell(b, c)}
      {const u = $derived(useOf(b.id))}
      {#if c.id === 'id'}
        <span class="mono block font-medium text-fg">{b.id}</span>
        <span class="block text-[13px] text-muted">{budgetSummary(b, currency)}</span>
      {:else if c.id === 'subject'}
        <span class="block text-[13px] text-muted">{scopeLabel(b.scope)}</span>
        <span class="mono block text-fg">{b.subject}</span>
        {#if subjectText(b)}<span class="block text-[13px] text-muted">{subjectText(b)}</span>{/if}
      {:else if c.id === 'use'}
        <div class="min-w-[16rem]">
          {#if u}<BudgetMeters use={u} {currency} {now} label="Budget {b.id}" />
          {:else if live.loading}<span class="text-[13px] text-faint">Reading…</span>
          {:else}<span class="text-[13px] text-faint">Not counted yet (applied with the next configuration).</span>{/if}
        </div>
      {:else}
        <div class="flex justify-end gap-2">
          <button class="btn btn-sm" onclick={() => edit(b)}>{canWrite ? 'Edit' : 'View'}</button>
          {#if canWrite}<button class="btn btn-sm btn-danger" onclick={() => remove(b)} disabled={busy}>Remove</button>{/if}
        </div>
      {/if}
    {/snippet}
  </DataTable>
  <p class="text-[13px] text-faint">{live.data?.note ? `${live.data.note[0]?.toUpperCase()}${live.data.note.slice(1)}.` : 'Spend is estimated from the price tables, not invoiced.'} Before a call the gateway reserves the most it can cost; budgets are per gateway node. Windows are UTC days and months.</p>
</div>

<Modal bind:open dirty={canWrite && dirty} size="md" title={editing ? `${canWrite ? 'Edit' : 'Budget'} ${editing.id}` : 'Add budget'}
  description={canWrite ? 'Saved as a new configuration version right away.' : 'Read-only: changing budgets needs the configuration permission.'}>
  <form class="flex flex-col gap-3.5" onsubmit={save} novalidate>
    <fieldset class="m-0 flex min-w-0 flex-col gap-3.5 border-0 p-0" disabled={!canWrite}>
      <Field id="ab-id" label="Id" error={err('id')} hint={editing ? 'Fixed once created.' : 'A name for the budget, e.g. team-a-monthly.'}>
        <input id="ab-id" class="input mono" bind:value={f.id} readonly={editing !== null} autocomplete="off" spellcheck="false" aria-invalid={!!shown.id} />
      </Field>
      <div class="grid gap-3.5 sm:grid-cols-[10rem_minmax(0,1fr)]">
        <Field id="ab-scope" label="Applies to" error={err('scope')}>
          <select id="ab-scope" class="input" bind:value={f.scope} onchange={() => (f.subject = '')}>
            {#each BUDGET_SCOPES as s (s.id)}<option value={s.id}>{s.label}</option>{/each}
          </select>
        </Field>
        {#if f.scope === 'consumer'}
          <Field id="ab-subject" label="Consumer" error={err('subject')} hint="All its keys and tokens.">
            <select id="ab-subject" class="input" bind:value={f.subject} aria-invalid={!!shown.subject}>
              <option value="">Choose…</option>
              {#each subjects.consumers as c (c.id)}<option value={c.id}>{c.id}{c.name && c.name !== c.id ? ` (${c.name})` : ''}</option>{/each}
              {#if f.subject && !subjects.consumers.some((c) => c.id === f.subject)}<option value={f.subject}>{f.subject} (missing)</option>{/if}
            </select>
          </Field>
        {:else if f.scope === 'key'}
          <Field id="ab-subject" label="API key" error={err('subject')} hint="One key of a consumer, by its id.">
            <select id="ab-subject" class="input mono" bind:value={f.subject} aria-invalid={!!shown.subject}>
              <option value="">Choose…</option>
              {#each subjects.keys as k (k.id)}<option value={k.id}>{k.id} · {k.consumer}{k.label ? ` · ${k.label}` : ''}</option>{/each}
              {#if f.subject && !subjects.keys.some((k) => k.id === f.subject)}<option value={f.subject}>{f.subject} (missing)</option>{/if}
            </select>
          </Field>
        {:else}
          <Field id="ab-subject" label="Tenant" error={err('subject')} hint="Every AI route of this tenant.">
            <input id="ab-subject" class="input mono" bind:value={f.subject} autocomplete="off" spellcheck="false" aria-invalid={!!shown.subject} />
          </Field>
        {/if}
      </div>
      {#if f.scope !== 'tenant' && doc.data && !subjects.consumers.length}
        <p class="text-[13px] text-muted">There are no consumers yet. <a class="link" href="#/api-gateway/consumers">Add a consumer</a> under API Gateway.</p>
      {/if}
      <fieldset class="m-0 min-w-0 border-0 p-0">
        <legend class="label">Limits</legend>
        <p class="mb-2 text-xs text-muted">Empty: no limit in that window. Spend in {currency}, estimated from the price tables; tokens are prompt plus completion.</p>
        <div class="grid gap-3 sm:grid-cols-2">
          <Field id="ab-ds" label="Spend per day" error={err('daily_spend')}><input id="ab-ds" class="input mono" inputmode="decimal" bind:value={f.daily_spend} placeholder="5.00" autocomplete="off" aria-invalid={!!shown.daily_spend} /></Field>
          <Field id="ab-ms" label="Spend per month" error={err('monthly_spend')}><input id="ab-ms" class="input mono" inputmode="decimal" bind:value={f.monthly_spend} placeholder="100.00" autocomplete="off" aria-invalid={!!shown.monthly_spend} /></Field>
          <Field id="ab-dt" label="Tokens per day" error={err('daily_tokens')}><input id="ab-dt" class="input mono" inputmode="numeric" bind:value={f.daily_tokens} placeholder="2000000" autocomplete="off" aria-invalid={!!shown.daily_tokens} /></Field>
          <Field id="ab-mt" label="Tokens per month" error={err('monthly_tokens')}><input id="ab-mt" class="input mono" inputmode="numeric" bind:value={f.monthly_tokens} placeholder="50000000" autocomplete="off" aria-invalid={!!shown.monthly_tokens} /></Field>
        </div>
        {#if err('limits')}<p class="field-error">{err('limits')}</p>{/if}
      </fieldset>
    </fieldset>
    <ErrorBanner message={formError} />
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (open = false)} disabled={busy}>{canWrite ? 'Cancel' : 'Close'}</button>
      {#if canWrite}<button type="submit" class="btn btn-primary" disabled={busy}>{busy ? 'Saving…' : 'Save budget'}</button>{/if}
    </div>
  </form>
</Modal>
