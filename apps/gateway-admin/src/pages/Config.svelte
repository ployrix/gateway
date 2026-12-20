<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import ErrorBanner from '../components/ErrorBanner.svelte';
  import Field from '../components/Field.svelte';
  import Icon from '../components/Icon.svelte';
  import Modal from '../components/Modal.svelte';
  import PageHeader from '../components/PageHeader.svelte';
  import PageState from '../components/PageState.svelte';
  import Tabs, { type TabItem } from '../components/Tabs.svelte';
  import UnavailableParts from '../components/UnavailableParts.svelte';
  import { api } from '../lib/api';
  import { confirmAction, toast } from '../lib/dialogs.svelte';
  import { collapseDiff, changedLines, diffLines } from '../lib/diff';
  import { ConfigDraft } from '../lib/draft.svelte';
  import { Loader } from '../lib/loader.svelte';
  import { router } from '../lib/router.svelte';
  import { session } from '../lib/session.svelte';
  import type { GatewayStatus, Versions } from '../lib/types';

  const draft = new ConfigDraft();
  const versions = new Loader<Versions>(() => api.versions());
  // Only read for the parts this build cannot serve; the page works without it.
  const status = new Loader<GatewayStatus>(() => api.gatewayStatus());
  const canWrite = $derived(session.can('config_write'));

  const tabs: TabItem[] = [
    { id: 'routes', label: 'Routes', href: '#/config/routes' },
    { id: 'upstreams', label: 'Upstreams', href: '#/config/upstreams' },
    { id: 'certificates', label: 'Certificates', href: '#/config/certificates' },
    { id: 'acme', label: 'ACME', href: '#/config/acme' },
    { id: 'listeners', label: 'Listeners', href: '#/config/listeners' },
    { id: 'tcp', label: 'TCP routes', href: '#/config/tcp' },
    { id: 'sets', label: 'Middleware sets', href: '#/config/sets' },
    { id: 'settings', label: 'Settings', href: '#/config/settings' },
    { id: 'json', label: 'JSON', href: '#/config/json' },
    { id: 'versions', label: 'Versions', href: '#/config/versions' },
  ];
  const active = $derived(tabs.find((t) => t.id === router.sub)?.id ?? 'routes');

  onMount(() => {
    void draft.load();
    void draft.loadSchema();
  });
  onDestroy(() => draft.dispose());

  // The versions list and the gateway's status follow the running version, whichever dialog
  // moved it (apply, rollback, domain, preset, set, site, import, rollout, removed parts).
  $effect(() => {
    if (draft.base === null) return;
    void versions.run(true);
    void status.run(true);
  });

  // Every edit, from the editor or a form, is checked with the gateway a moment later.
  $effect(() => {
    void draft.text;
    draft.scheduleCheck();
  });

  let noteOpen = $state(false);
  let reviewOpen = $state(false);
  let note = $state('');

  function openApply() {
    note = '';
    draft.applyError = '';
    reviewOpen = false;
    noteOpen = true;
  }
  async function apply(e: SubmitEvent) {
    e.preventDefault();
    const v = await draft.apply(note.trim());
    noteOpen = false;
    if (v !== null) {
      toast(`Applied as version ${v}.`);
    }
  }
  async function discard() {
    const ok = await confirmAction({ title: 'Discard your edits?', message: 'The draft goes back to the running configuration.', confirmLabel: 'Discard', danger: true });
    if (ok) draft.discard();
  }
  async function reload() {
    if (draft.dirty && !(await confirmAction({ title: 'Discard your edits?', message: 'Reloading replaces the draft with the running configuration.', confirmLabel: 'Discard and reload', danger: true }))) return;
    await draft.load();
    void versions.run(true);
    void status.run(true);
  }
  // The new version becomes the draft's base, which reloads the versions and the status.
  async function partsRemoved() {
    await draft.load();
    void versions.run(true);
    void status.run(true);
  }

  const diff = $derived.by(() => {
    if (!reviewOpen) return { rows: [], stat: { added: 0, removed: 0 } };
    const ops = diffLines(draft.savedText, draft.text);
    return { rows: collapseDiff(ops), stat: changedLines(ops) };
  });
  const canApply = $derived(canWrite && draft.dirty && draft.usable && draft.check.state !== 'bad' && !draft.busy);
</script>

{#snippet loading()}<PageState kind="loading" />{/snippet}
{#snippet failed()}<PageState kind="error" message="Could not load this tab. Reload to try again." />{/snippet}

<PageHeader title="Configuration" description="Running version {draft.base ?? 'none'}. Edit with the forms or as JSON; both change the same draft.">
  {#snippet actions()}<button class="btn btn-sm" onclick={reload}><Icon name="refresh" class="size-3.5" />Reload</button>{/snippet}
</PageHeader>

{#if draft.loading && !draft.savedText && !draft.loadError}
  <PageState kind="loading" />
{:else if draft.loadError}
  <PageState kind="error" message={draft.loadError} onretry={() => draft.load()} />
{:else}
  <div class="flex flex-col gap-4">
    <UnavailableParts status={status.data} {canWrite} onremoved={partsRemoved} caution={draft.dirty ? 'Your unsaved edits in the draft are discarded.' : ''} />
    {#if draft.conflict}
      <div class="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="alert">
        <span><strong>Someone else changed the configuration.</strong> Your edits were not applied. Reload to see the new version, then redo your change.</span>
        <button class="btn btn-sm" onclick={() => draft.load()}>Reload</button>
      </div>
    {/if}
    <ErrorBanner message={draft.applyError} />

    <Tabs items={tabs} current={active} label="Configuration sections" prefix="cfg" />
    <div id="cfg-panel" role="tabpanel" aria-labelledby="cfg-{active}">
      <!-- Each tab is its own chunk: the editor, schema completion and forms load when opened. -->
      {#if active === 'json'}{#await import('./config/JsonTab.svelte')}{@render loading()}{:then m}<m.default {draft} {canWrite} />{:catch}{@render failed()}{/await}
      {:else if active === 'upstreams'}{#await import('./config/UpstreamsTab.svelte')}{@render loading()}{:then m}<m.default {draft} {canWrite} />{:catch}{@render failed()}{/await}
      {:else if active === 'acme'}{#await import('./config/AcmeTab.svelte')}{@render loading()}{:then m}<m.default {draft} {canWrite} />{:catch}{@render failed()}{/await}
      {:else if active === 'certificates'}{#await import('./config/CertificatesTab.svelte')}{@render loading()}{:then m}<m.default {draft} {canWrite} />{:catch}{@render failed()}{/await}
      {:else if active === 'listeners'}{#await import('./config/ListenersTab.svelte')}{@render loading()}{:then m}<m.default {draft} {canWrite} />{:catch}{@render failed()}{/await}
      {:else if active === 'tcp'}{#await import('./config/TcpRoutesTab.svelte')}{@render loading()}{:then m}<m.default {draft} {canWrite} />{:catch}{@render failed()}{/await}
      {:else if active === 'sets'}{#await import('./config/SetsTab.svelte')}{@render loading()}{:then m}<m.default {draft} {canWrite} />{:catch}{@render failed()}{/await}
      {:else if active === 'settings'}{#await import('./config/SettingsTab.svelte')}{@render loading()}{:then m}<m.default {draft} {canWrite} />{:catch}{@render failed()}{/await}
      {:else if active === 'versions'}{#await import('./config/VersionsTab.svelte')}{@render loading()}{:then m}<m.default {draft} {versions} {canWrite} />{:catch}{@render failed()}{/await}
      {:else}{#await import('./config/RoutesTab.svelte')}{@render loading()}{:then m}<m.default {draft} {canWrite} />{:catch}{@render failed()}{/await}{/if}
    </div>

    {#if draft.dirty}
      <div class="sticky bottom-3 z-20 flex flex-wrap items-center justify-between gap-x-4 gap-y-2 rounded-lg border border-line-strong bg-raised px-3 py-2.5 shadow-pop" role="region" aria-label="Unsaved changes">
        <div class="min-w-0">
          <p class="font-medium">
            {#if draft.changes.total > 0}{draft.changes.total} unsaved {draft.changes.total === 1 ? 'change' : 'changes'}&nbsp;<span class="font-normal text-muted">({draft.changes.text})</span>{:else if draft.problem}Unsaved edits{:else}Unsaved edits&nbsp;<span class="font-normal text-muted">(formatting only)</span>{/if}
          </p>
          <p class="text-xs {draft.problem || draft.check.state === 'bad' ? 'text-bad' : draft.check.state === 'ok' ? 'text-ok' : 'text-muted'}" role="status">
            {#if draft.problem}The JSON has an error (line {draft.problem.line}).
            {:else if draft.check.state === 'bad'}{draft.check.message}{#if draft.check.hint}<span class="block text-muted">{draft.check.hint}</span>{/if}
            {:else if draft.check.state === 'ok'}The gateway accepts this configuration.
            {:else}Checking with the gateway…{/if}
          </p>
        </div>
        <div class="flex flex-wrap gap-2">
          <button class="btn btn-sm" onclick={discard}>Discard</button>
          <button class="btn btn-sm" onclick={() => (reviewOpen = true)}>Review changes</button>
          {#if canWrite}<button class="btn btn-sm btn-primary" onclick={openApply} disabled={!canApply}>Apply…</button>{/if}
        </div>
      </div>
    {/if}
  </div>
{/if}

<Modal bind:open={noteOpen} title="Apply configuration" description="Applies the draft to the running gateway as a new version (based on version {draft.base ?? 'none'}).">
  <form class="flex flex-col gap-3.5" onsubmit={apply} novalidate>
    <p class="text-muted">{draft.changes.total ? `${draft.changes.total} ${draft.changes.total === 1 ? 'change' : 'changes'}: ${draft.changes.text}.` : 'Formatting changes only.'}</p>
    <Field id="cfg-note" label="Note" hint="What changed and why (optional)">
      <input id="cfg-note" class="input" bind:value={note} maxlength="200" />
    </Field>
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (noteOpen = false)}>Cancel</button>
      <button type="submit" class="btn btn-primary" disabled={draft.busy}>Apply</button>
    </div>
  </form>
</Modal>

<Modal bind:open={reviewOpen} size="lg" title="Review changes" description="Compared with the running configuration (version {draft.base ?? 'none'}).">
  <p class="mb-3 text-muted">{diff.stat.added} lines added, {diff.stat.removed} removed.</p>
  {#if diff.stat.added + diff.stat.removed === 0}
    <p>No differences.</p>
  {:else}
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <div class="max-h-[50vh] overflow-auto rounded-lg border border-line bg-sunken font-mono text-[13px] leading-normal" role="region" aria-label="Line diff" tabindex="0">
      {#each diff.rows as r, i (i)}
        {#if r.op === 'skip'}
          <div class="px-3 whitespace-pre text-faint">… {r.count} unchanged lines</div>
        {:else}
          <div class="px-3 whitespace-pre {r.op === 'add' ? 'bg-ok/15' : r.op === 'del' ? 'bg-bad/15' : ''}">{r.op === 'add' ? '+ ' : r.op === 'del' ? '- ' : '  '}{r.text}</div>
        {/if}
      {/each}
    </div>
  {/if}
  <div class="mt-3 flex justify-end gap-2">
    <button type="button" class="btn" onclick={() => (reviewOpen = false)}>Close</button>
    {#if canApply}<button type="button" class="btn btn-primary" onclick={openApply}>Apply…</button>{/if}
  </div>
</Modal>
