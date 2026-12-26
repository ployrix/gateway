<script lang="ts">
  import { HEALTH_BADGE, liveTarget, targetHealth } from '../../lib/health';
  import { StatusPoll } from '../../lib/statuspoll.svelte';
  import { otherRows } from '../../lib/rows';
  import ConfirmDelete from '../../components/ConfirmDelete.svelte';
  import DataTable from '../../components/DataTable.svelte';
  import Field from '../../components/Field.svelte';
  import Modal from '../../components/Modal.svelte';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { BALANCING, HASH_BY, formToUpstream, upstreamToForm } from '../../lib/forms';
  import { commonTenant, list, mayChange, removeAt, str, upsert, usedBy, type Item } from '../../lib/gwconfig';
  import { session } from '../../lib/session.svelte';
  import type { Column } from '../../lib/table';
  import { HASH_NAMED, hasErrors, isHttpsTarget, validateUpstream, type UpstreamForm } from '../../lib/validation';
  import Blocked from './Blocked.svelte';
  import RolloutModal from './RolloutModal.svelte';

  let { draft, canWrite }: { draft: ConfigDraft; canWrite: boolean } = $props();

  interface Row {
    index: number;
    item: Item;
  }
  const doc = $derived(draft.doc ?? {});
  const rows = $derived<Row[]>(list(doc, 'upstreams').map((item, index) => ({ index, item })));
  const targetsOf = (i: Item) => (Array.isArray(i.targets) ? (i.targets as Item[]) : []);

  let open = $state(false);
  let deleteOpen = $state(false);
  let editing = $state<Row | null>(null);
  let removing = $state<Row | null>(null);
  let rolloutOpen = $state(false);
  let rollingOut = $state('');
  let f = $state<UpstreamForm>(upstreamToForm(null, { tenant: '' }));
  let tried = $state(false);

  /** The form as it was opened, to tell whether there are unsaved edits. */
  let opened = $state('');
  const snapshot = () => JSON.stringify(f);
  const dirty = $derived(open && opened !== '' && snapshot() !== opened);

  const errors = $derived(validateUpstream(f, { otherIds: otherRows(rows, editing).map((r) => str(r.item, 'id')) }));
  const shown = $derived(tried ? errors : {});
  const https = $derived(f.targets.some((t) => isHttpsTarget(t.address)));

  function openForm(row: Row | null) {
    editing = row;
    f = upstreamToForm(row?.item ?? null, { tenant: commonTenant(doc) });
    tried = false;
    opened = snapshot();
    open = true;
  }
  function save(e: SubmitEvent) {
    e.preventDefault();
    tried = true;
    if (hasErrors(errors)) return;
    draft.setDoc(upsert(doc, 'upstreams', formToUpstream(editing?.item ?? null, f), editing?.index ?? null));
    open = false;
  }
  const used = $derived(removing ? usedBy(doc, 'upstreams', str(removing.item, 'id')) : []);

  // Live state of each target (from the running gateway), beside its address.
  const poll = new StatusPoll();
  $effect(() => poll.start());
  const dot = { ok: 'bg-ok', warn: 'bg-warn', bad: 'bg-bad', neutral: 'bg-faint' } as const;

  const cols: Column<Row>[] = [
    { id: 'id', label: 'Upstream', sort: (r) => str(r.item, 'id') },
    { id: 'targets', label: 'Targets', sort: (r) => targetsOf(r.item).length },
    { id: 'used', label: 'Used by', class: 'hidden xl:table-cell' },
    { id: 'balancing', label: 'Balancing', sort: (r) => str(r.item, 'balancing'), class: 'hidden md:table-cell whitespace-nowrap' },
    { id: 'health', label: 'Health check', class: 'hidden lg:table-cell whitespace-nowrap' },
    { id: 'actions', label: '', end: true },
  ];
</script>

{#if !draft.usable}
  <Blocked {draft} />
{:else}
  <div class="mb-3 flex flex-wrap items-center justify-between gap-2">
    <p class="text-[13px] text-muted tabular-nums">{rows.length === 1 ? '1 upstream' : `${rows.length} upstreams`}</p>
    {#if canWrite}<button class="btn btn-sm btn-primary" onclick={() => openForm(null)}>Add upstream</button>{/if}
  </div>
  <DataTable label="Upstreams" {rows} columns={cols} key={(r) => `${r.index}:${str(r.item, 'id')}`} text={(r) => `${str(r.item, 'id')} ${targetsOf(r.item).map((t) => str(t, 'address')).join(' ')}`} empty={{ title: 'No upstreams', text: 'An upstream is a group of backend addresses that routes forward to.' }}>
    {#snippet cell(r, c)}
      {#if c.id === 'id'}<span class="mono inline-block min-w-[5rem] break-words">{str(r.item, 'id')}</span>
      {:else if c.id === 'targets'}
        {#if targetsOf(r.item).length === 0}<span class="text-bad">No targets: requests get 502</span>{/if}
        <ul class="flex min-w-[9rem] flex-col gap-0.5">
          {#each targetsOf(r.item) as t (str(t, 'address'))}
            {const live = $derived(liveTarget(poll.current, str(r.item, 'id'), str(t, 'address')))}
            {const b = $derived(live ? HEALTH_BADGE[targetHealth(live)] : null)}
            <li class="flex flex-wrap items-center gap-x-2">
              <span class="size-1.5 shrink-0 rounded-full {b ? dot[b.tone] : 'bg-line-strong'}" aria-hidden="true"></span>
              <span class="mono [overflow-wrap:anywhere]">{str(t, 'address')}</span>
              <span class="text-[12px] text-muted">{b ? b.text : 'not running yet'}{t.weight !== undefined && Number(t.weight) !== 1 ? ` · weight ${String(t.weight)}` : ''}{live?.answers_in_ms !== undefined ? ` · ${live.answers_in_ms} ms` : ''}{live?.starting ? ' · starting slowly' : ''}</span>
              {#if live?.check_error}<span class="text-[12px] text-bad [overflow-wrap:anywhere]">{live.check_error}</span>{/if}
            </li>
          {/each}
        </ul>
      {:else if c.id === 'used'}{const u = $derived(usedBy(doc, 'upstreams', str(r.item, 'id')))}<span class={u.length ? '' : 'text-muted'}>{u.length ? u.join(', ') : 'No route'}</span>
      {:else if c.id === 'balancing'}{BALANCING.find((b) => b.value === (str(r.item, 'balancing') || 'round_robin'))?.label ?? str(r.item, 'balancing')}
      {:else if c.id === 'health'}
        {#if r.item.health_check && typeof r.item.health_check === 'object'}<span class="mono">{str(r.item.health_check as Item, 'path')}</span>{:else}<span class="text-muted">none</span>{/if}
      {:else if canWrite && !mayChange(r.item, session.me?.user.role === 'owner')}<span class="text-[12px] text-muted">Only an owner may change it</span>
      {:else if canWrite}
        <span class="inline-flex gap-1.5">
          <button class="btn btn-sm" onclick={() => openForm(r)} aria-label="Edit upstream {str(r.item, 'id')}">Edit</button>
          <button class="btn btn-sm" onclick={() => { rollingOut = str(r.item, 'id'); rolloutOpen = true; }} aria-label="Canary rollout on upstream {str(r.item, 'id')}">Canary…</button>
          <button class="btn btn-sm btn-danger" onclick={() => { removing = r; deleteOpen = true; }} aria-label="Delete upstream {str(r.item, 'id')}">Delete</button>
        </span>
      {/if}
    {/snippet}
  </DataTable>
{/if}

<Modal bind:open {dirty} size="lg" title={editing ? `Edit upstream ${str(editing.item, 'id')}` : 'Add upstream'} description="Changes go to the draft. Nothing reaches the gateway until you apply.">
  <form class="flex flex-col gap-3.5" onsubmit={save} novalidate>
    <div class="grid gap-3.5 sm:grid-cols-2">
      <Field id="up-id" label="Id" error={shown.id}><input id="up-id" class="input mono" bind:value={f.id} autocomplete="off" aria-invalid={!!shown.id} /></Field>
      <Field id="up-tenant" label="Tenant" error={shown.tenant}><input id="up-tenant" class="input mono" bind:value={f.tenant} autocomplete="off" aria-invalid={!!shown.tenant} /></Field>
    </div>
    <fieldset class="m-0 min-w-0 border-0 p-0">
      <legend class="label">Targets</legend>
      <div class="flex flex-col gap-2">
        {#each f.targets as t, i (i)}
          <div class="grid grid-cols-[1fr_5.5rem_auto] items-start gap-2">
            <div>
              <input class="input mono" aria-label="Target {i + 1} address" placeholder="10.0.0.5:8080" bind:value={t.address} spellcheck="false" autocomplete="off" aria-invalid={!!shown.target?.[i]} />
              {#if shown.target?.[i]}<p class="field-error">{shown.target[i]}</p>{/if}
            </div>
            <input class="input mono" aria-label="Target {i + 1} weight" placeholder="weight" inputmode="numeric" bind:value={t.weight} autocomplete="off" />
            <button type="button" class="btn btn-sm" aria-label="Remove target {i + 1}" onclick={() => (f.targets = f.targets.filter((_, j) => j !== i))}>Remove</button>
          </div>
        {/each}
      </div>
      {#if shown.targets}<p class="field-error" role="alert">{shown.targets}</p>{/if}
      <button type="button" class="btn btn-sm mt-2" onclick={() => (f.targets = [...f.targets, { address: '', weight: '' }])}>Add target</button>
      <p class="field-hint">host:port, or https://host:port to reach the application over TLS. Weight is optional (default 1).</p>
    </fieldset>
    {#if https}
      <fieldset class="m-0 flex min-w-0 flex-col gap-3.5 border-0 p-0">
        <legend class="label">Application certificate</legend>
        <p class="field-hint">Always checked. With nothing set, it must come from a public authority and be for the host in the address.</p>
        <Field id="up-tls-name" label="Name in the certificate" error={shown.tls_name} hint="Only when it is not the host in the address."><input id="up-tls-name" class="input mono" bind:value={f.tls_name} autocomplete="off" spellcheck="false" aria-invalid={!!shown.tls_name} /></Field>
        <Field id="up-tls-ca" label="Private authority (PEM)" error={shown.tls_ca} hint="Trusted in place of the public ones."><textarea id="up-tls-ca" class="input mono h-20 text-xs" bind:value={f.tls_ca} spellcheck="false" autocapitalize="off" autocomplete="off" aria-invalid={!!shown.tls_ca}></textarea></Field>
        <Field id="up-tls-pins" label="Only these certificates" error={shown.tls_pins} hint="For a self-signed one: sha256: and its fingerprint, one per line."><textarea id="up-tls-pins" class="input mono h-14 text-xs" bind:value={f.tls_pins} spellcheck="false" autocapitalize="off" autocomplete="off" aria-invalid={!!shown.tls_pins}></textarea></Field>
        <div class="grid gap-3.5 sm:grid-cols-2">
          <Field id="up-tls-cert" label="Gateway's certificate file" error={shown.tls_cert} hint="Only when the application asks for one."><input id="up-tls-cert" class="input mono" bind:value={f.tls_cert} autocomplete="off" spellcheck="false" aria-invalid={!!shown.tls_cert} /></Field>
          <Field id="up-tls-key" label="Its key file" error={shown.tls_key}><input id="up-tls-key" class="input mono" bind:value={f.tls_key} autocomplete="off" spellcheck="false" aria-invalid={!!shown.tls_key} /></Field>
        </div>
      </fieldset>
    {/if}
    <Field id="up-bal" label="Balancing">
      <select id="up-bal" class="input" bind:value={f.balancing}>
        {#each BALANCING as b (b.value)}<option value={b.value}>{b.label}</option>{/each}
        {#if !BALANCING.some((b) => b.value === f.balancing)}<option value={f.balancing}>{f.balancing}</option>{/if}
      </select>
    </Field>
    {#if f.balancing === 'consistent_hash'}
      <div class="grid gap-3.5 sm:grid-cols-2">
        <Field id="up-hash" label="Kept together by" hint="Requests without it go by their client's address.">
          <select id="up-hash" class="input" bind:value={f.hash_by}>
            {#each HASH_BY as h (h.value)}<option value={h.value}>{h.label}</option>{/each}
          </select>
        </Field>
        {#if HASH_NAMED.has(f.hash_by)}
          <Field id="up-hash-name" label="Its name" error={shown.hash_name}><input id="up-hash-name" class="input mono" bind:value={f.hash_name} autocomplete="off" spellcheck="false" aria-invalid={!!shown.hash_name} /></Field>
        {/if}
      </div>
    {/if}
    <div class="flex flex-col gap-2">
      <label class="flex items-center gap-2"><input type="checkbox" bind:checked={f.sticky_on} /> Keep each visitor on one target (sticky cookie)</label>
      {#if f.sticky_on}
        <div class="grid gap-3.5 sm:grid-cols-2">
          <Field id="up-st-cookie" label="Cookie name" error={shown.sticky_cookie} hint="Empty: made from the upstream's id. Not a cookie of the application."><input id="up-st-cookie" class="input mono" bind:value={f.sticky_cookie} autocomplete="off" spellcheck="false" aria-invalid={!!shown.sticky_cookie} /></Field>
          <Field id="up-st-age" label="Lifetime (s)" error={shown.sticky_age} hint="Empty: until the browser is closed."><input id="up-st-age" class="input mono" inputmode="numeric" bind:value={f.sticky_age} autocomplete="off" aria-invalid={!!shown.sticky_age} /></Field>
        </div>
      {/if}
    </div>
    <div class="flex flex-col gap-2">
      <label class="flex items-center gap-2"><input type="checkbox" bind:checked={f.hc_enabled} /> Check targets with an HTTP health check</label>
      {#if f.hc_enabled}
        <div class="grid gap-3.5 sm:grid-cols-2">
          <Field id="up-hc-path" label="Check path" error={shown.hc_path}><input id="up-hc-path" class="input mono" bind:value={f.hc_path} autocomplete="off" aria-invalid={!!shown.hc_path} /></Field>
          <Field id="up-hc-int" label="Interval (ms)" error={shown.hc_interval_ms} hint="Empty: 5000."><input id="up-hc-int" class="input mono" inputmode="numeric" bind:value={f.hc_interval_ms} autocomplete="off" aria-invalid={!!shown.hc_interval_ms} /></Field>
          <Field id="up-hc-status" label="Healthy statuses" error={shown.hc_status} hint="Such as 200 or 2xx, 401. Empty: 200 to 399."><input id="up-hc-status" class="input mono" bind:value={f.hc_status} autocomplete="off" spellcheck="false" aria-invalid={!!shown.hc_status} /></Field>
          <Field id="up-hc-body" label="Text in the answer" error={shown.hc_body} hint="An error page sent with 200 does not have it. Empty: any answer."><input id="up-hc-body" class="input mono" bind:value={f.hc_body} autocomplete="off" spellcheck="false" aria-invalid={!!shown.hc_body} /></Field>
        </div>
      {/if}
    </div>
    <p class="text-xs text-muted">Other settings (timeouts, passive health, fallback) are kept as they are. Edit them in the JSON tab.</p>
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (open = false)}>Cancel</button>
      <button type="submit" class="btn btn-primary">{editing ? 'Save to draft' : 'Add to draft'}</button>
    </div>
  </form>
</Modal>

{#if removing}
  <ConfirmDelete bind:open={deleteOpen} what="upstream" name={str(removing.item, 'id')} undoable consequence="Removes the upstream from the draft.{used.length ? ` Still used by ${used.join(', ')}: the gateway will reject the configuration until those are changed.` : ''} Nothing changes on the gateway until you apply." onconfirm={async () => { if (removing) draft.setDoc(removeAt(doc, 'upstreams', removing.index)); }} />
{/if}

{#if rolloutOpen && rollingOut}<RolloutModal bind:open={rolloutOpen} {draft} upstream={rollingOut} />{/if}
