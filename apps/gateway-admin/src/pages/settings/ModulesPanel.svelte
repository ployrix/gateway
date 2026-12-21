<script lang="ts">
  import { onMount } from 'svelte';
  import EmptyState from '../../components/EmptyState.svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Modal from '../../components/Modal.svelte';
  import Panel from '../../components/Panel.svelte';
  import PanelState from '../../components/PanelState.svelte';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import { api } from '../../lib/api';
  import { toast } from '../../lib/dialogs.svelte';
  import { collapseDiff, diffLines } from '../../lib/diff';
  import {
    healthBadge, lockReason, nextSwitch, runtimeText, stateBadge, titleOf,
    type ModuleReport, type ModuleUse,
  } from '../../lib/modules';
  import { ModuleSwitch, modules } from '../../lib/modules.svelte';
  import { NAV } from '../../lib/nav';
  import { session } from '../../lib/session.svelte';

  // A module is a capability of the whole gateway: switching it needs the settings permission
  // (owners and administrators); the server checks this too.
  const canWrite = $derived(session.can('settings'));
  // A module this build does not have is not named as a reason to keep another one on.
  const inBuild = (all: readonly ModuleReport[], ids: readonly string[]) => ids.filter((d) => all.find((o) => o.id === d)?.compiled !== false);

  onMount(() => {
    // Health and the live footprint change: show the stored list at once, then the current one.
    if (modules.report) void modules.refresh();
    else void modules.ensure();
  });

  const flow = new ModuleSwitch({
    config: () => api.config(),
    dryRun: api.moduleDryRun,
    apply: api.switchModule,
    refresh: () => modules.refresh(),
    notify: (m) => toast(m),
  });
  const review = $derived(flow.review);
  const blockers = $derived(flow.blockers);

  const verb = (enabled: boolean) => (enabled ? 'Enable' : 'Disable');
  const start = (m: ModuleReport) => void flow.start(m);
  const confirm = () => void flow.confirm();

  const diff = $derived(review && review.phase !== 'checking' ? collapseDiff(diffLines(review.before, review.after)) : []);
  const ownPages = (m: ModuleReport) => m.navigation.filter((h) => !h.fields?.length).map((h) => h.path);
  /** A section by its menu name where the panel has one (`Cache (/cache)`). */
  const sectionName = (path: string) => {
    const item = NAV.find((n) => n.href === path);
    return item ? `${item.label} (${path})` : path;
  };

  const MAX_USERS = 3;
</script>

{#snippet usersList(users: ModuleUse[], total: number)}
  {#if total === 0}<span class="text-muted">Nothing in the configuration</span>
  {:else}
    <ul class="flex flex-col gap-0.5">
      {#each users.slice(0, MAX_USERS) as u (u.path)}
        <li class="min-w-0">{u.what} <span class="mono text-faint">{u.path}</span></li>
      {/each}
      {#if total > MAX_USERS}<li class="text-muted">and {total - MAX_USERS} more</li>{/if}
    </ul>
  {/if}
{/snippet}

{#snippet moduleRow(m: ModuleReport, all: ModuleReport[])}
  {const state = $derived(stateBadge(m))}
  {const health = $derived(healthBadge(m))}
  {const target = $derived(nextSwitch(m))}
  {const live = $derived(m.state === 'enabled' || m.state === 'not_compiled')}
  <li class="flex flex-col gap-3 px-4 py-3.5 sm:flex-row sm:items-start sm:justify-between sm:gap-6" aria-labelledby="mod-{m.id}">
    <div class="min-w-0 flex-1">
      <div class="flex flex-wrap items-center gap-x-3 gap-y-1">
        <h3 id="mod-{m.id}" class="font-medium">{m.title}</h3>
        <span class="mono text-[13px] text-faint">{m.id} · {m.version}</span>
        <StatusBadge tone={state.tone} text={state.text} />
        {#if live}<StatusBadge tone={health.tone} text={health.text} />{/if}
      </div>
      <p class="mt-1 max-w-3xl text-muted">{m.description}</p>
      {#if live && m.health.detail && m.health.status !== 'idle'}
        <p class="mt-1 text-[13px] {health.tone === 'bad' ? 'text-bad' : health.tone === 'warn' ? 'text-warn' : 'text-muted'}">{m.health.detail}</p>
      {/if}
      {#if m.availability === 'planned'}
        <dl class="facts mt-2.5 text-[13px]!">
          {#if m.planned}<dt>Planned for</dt><dd>{m.planned}</dd>{/if}
          {#if m.depends_on.length}<dt>Needs</dt><dd>{m.depends_on.map((d) => titleOf(all, d)).join(', ')}</dd>{/if}
        </dl>
      {:else}
        <dl class="facts mt-2.5 text-[13px]!">
          <dt>Running now</dt><dd class="mono">{runtimeText(m.runtime)}</dd>
          <dt>Used by</dt><dd>{@render usersList(m.used_by, m.used_by_total)}</dd>
          {#if m.process_users.length}<dt>Process flags</dt><dd class="mono">{m.process_users.join(' ')}</dd>{/if}
          {#if m.depends_on.length}<dt>Needs</dt><dd>{m.depends_on.map((d) => titleOf(all, d)).join(', ')}</dd>{/if}
          {#if inBuild(all, m.required_by).length}<dt>Needed by</dt><dd>{inBuild(all, m.required_by).map((d) => titleOf(all, d)).join(', ')}</dd>{/if}
        </dl>
        <details class="mt-2 text-[13px]">
          <summary class="w-fit cursor-pointer rounded text-muted hover:text-fg">Resources and documentation</summary>
          <dl class="facts mt-2 text-[13px]!">
            <dt>Cost when used</dt><dd>{m.resources}</dd>
            <dt>Build</dt><dd>{#if m.cargo_feature}Cargo feature <span class="mono">{m.cargo_feature}</span>, {m.compiled ? 'in this build' : 'not in this build'}{:else}Always compiled in{/if}</dd>
            {#if ownPages(m).length}<dt>Panel sections</dt><dd class="mono">{ownPages(m).join(', ')}</dd>{/if}
            <dt>Documentation</dt><dd class="mono">docs/{m.docs}</dd>
          </dl>
        </details>
      {/if}
    </div>
    <div class="shrink-0 sm:pt-0.5">
      {#if target !== null && canWrite}
        <button type="button" class="btn btn-sm" onclick={() => start(m)} aria-label="{verb(target)} {m.title}">{verb(target)}…</button>
      {:else if lockReason(m)}
        <p class="max-w-56 text-[13px] text-muted">{lockReason(m)}</p>
      {/if}
    </div>
  </li>
{/snippet}

<div class="flex flex-col gap-4">
  {#if flow.conflict}
    <div class="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="alert">
      <span><strong>The configuration changed.</strong> {flow.conflict}</span>
      <button class="btn btn-sm" onclick={() => (flow.conflict = '')}>Dismiss</button>
    </div>
  {/if}
  <PanelState loader={modules.loader} what="the modules">
    {#snippet children(report)}
      {const available = $derived(report.modules.filter((m) => m.availability !== 'planned'))}
      {const planned = $derived(report.modules.filter((m) => m.availability === 'planned'))}
      {const on = $derived(available.filter((m) => m.state === 'enabled').length)}
      <Panel title="Modules" description="What this gateway runs. {on} of {available.length} on · gateway {report.version} · panel {report.panel_version}{report.revision ? ` · revision ${report.revision}` : ''}" flush>
        {#snippet actions()}
          <button class="btn btn-sm" onclick={() => modules.refresh()} disabled={modules.loader.loading}>Reload</button>
        {/snippet}
        {#if !canWrite}<p class="border-b border-line px-4 py-2.5 text-[13px] text-muted">Your account can view modules; switching them needs the settings permission (owners and administrators).</p>{/if}
        {#if available.length === 0}
          <EmptyState icon="modules" title="No modules reported" text="The gateway answered without any modules. Check that the panel and the gateway are the same version." />
        {:else}
          <ul class="divide-y divide-line">
            {#each available as m (m.id)}{@render moduleRow(m, report.modules)}{/each}
          </ul>
        {/if}
      </Panel>
      {#if planned.length}
        <Panel title="Planned" description="Announced for later versions. They cannot be switched on yet." flush>
          <ul class="divide-y divide-line">
            {#each planned as m (m.id)}{@render moduleRow(m, report.modules)}{/each}
          </ul>
        </Panel>
      {/if}
    {/snippet}
  </PanelState>
</div>

<!-- The dialog is open while a switch is reviewed; closing it drops the review. -->
<Modal bind:open={() => review !== null, (v) => { if (!v) flow.close(); }} size="lg" title={review ? `${verb(review.enabled)} ${review.module.title}?` : ''}
  description={review && review.base !== null ? `Writes a new configuration version based on version ${review.base}.` : 'Checks the change with the current configuration first.'}
>
  {#if review}
    {#if review.phase === 'checking'}
      <p class="flex items-center gap-2 text-muted" role="status">
        <span class="size-4 animate-spin rounded-full border-2 border-line border-t-accent" aria-hidden="true"></span>Checking what uses {review.module.title}…
      </p>
    {:else}
      <div class="flex flex-col gap-4">
        <ErrorBanner message={review.error} />
        {#if blockers}
          <div class="rounded-lg border border-bad/25 bg-bad-soft px-3 py-2.5" role="alert">
            <p class="font-medium text-bad">The gateway refuses this change. Nothing was changed.</p>
            {#if blockers.message}<p class="mt-1 text-bad">{blockers.message}</p>{/if}
            {#if blockers.errors.length}
              <ul class="mt-2 flex flex-col gap-1 text-[13px]">
                {#each blockers.errors as e, i (i)}<li><span class="mono text-faint">{e.path || 'document'}</span> {e.message}</li>{/each}
              </ul>
            {/if}
          </div>
          {#if blockers.usedBy.length}
            <section aria-labelledby="mod-used">
              <h3 id="mod-used" class="label mb-1.5">Used by ({blockers.usedBy.length})</h3>
              <ul class="flex flex-col gap-1 text-[13px]">
                {#each blockers.usedBy as u (u.path)}<li>{u.what} <span class="mono text-faint">{u.path}</span></li>{/each}
              </ul>
              <p class="mt-2 text-[13px] text-muted">Remove these settings in <a class="link" href="#/config" onclick={() => flow.close()}>Configuration</a> first, then switch the module.</p>
            </section>
          {/if}
        {:else if review.dry}
          {#if !review.enabled}
            <dl class="facts">
              <dt>Stops</dt><dd class="mono">{runtimeText(review.module.runtime)}</dd>
              {#if ownPages(review.module).length}<dt>Hides</dt><dd>{ownPages(review.module).map(sectionName).join(', ')}</dd>{/if}
              <dt>Used by</dt><dd>Nothing in the configuration</dd>
            </dl>
          {:else}
            <p class="text-muted">The module starts its tasks only for settings that use it; enabling it starts nothing by itself.</p>
          {/if}
          {#if !review.dry.changes}<p class="text-muted">The configuration already says this; no new version is needed.</p>{/if}
        {/if}

        {#if review.before !== review.after}
          <section aria-labelledby="mod-diff">
            <h3 id="mod-diff" class="label mb-1.5">{blockers ? 'The change it would make' : 'Change to the configuration'}</h3>
            <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
            <div class="max-h-[40vh] overflow-auto rounded-lg border border-line bg-sunken py-1 font-mono text-[13px] leading-normal" role="region" aria-label="Configuration diff" tabindex="0">
              {#each diff as r, i (i)}
                {#if r.op === 'skip'}
                  <div class="px-3 whitespace-pre text-faint">… {r.count} unchanged lines</div>
                {:else}
                  <div class="px-3 whitespace-pre {r.op === 'add' ? 'bg-ok/15' : r.op === 'del' ? 'bg-bad/15' : ''}">{r.op === 'add' ? '+ ' : r.op === 'del' ? '- ' : '  '}{r.text}</div>
                {/if}
              {/each}
            </div>
          </section>
        {/if}

        <div class="flex justify-end gap-2">
          <button type="button" class="btn" onclick={() => flow.close()}>{blockers ? 'Close' : 'Cancel'}</button>
          {#if !blockers && !review.error}
            <button type="button" class="btn {review.enabled ? 'btn-primary' : 'btn-danger'}" onclick={confirm} disabled={!flow.canConfirm}>
              {review.phase === 'applying' ? 'Applying…' : `${verb(review.enabled)} ${review.module.title}`}
            </button>
          {/if}
        </div>
      </div>
    {/if}
  {/if}
</Modal>
