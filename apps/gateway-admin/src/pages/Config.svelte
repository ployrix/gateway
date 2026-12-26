<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import ErrorBanner from '../components/ErrorBanner.svelte';
  import StatusBadge from '../components/StatusBadge.svelte';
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
  import { changeLines, errorPlace } from '../lib/review';

  const draft = new ConfigDraft();
  const versions = new Loader<Versions>(() => api.versions());
  // Only read for the parts this build cannot serve; the page works without it.
  const status = new Loader<GatewayStatus>(() => api.gatewayStatus());
  const canWrite = $derived(session.can('config_write'));

  // Everyday sections first; History before the advanced ones, so it is never under "More".
  const tabs: TabItem[] = [
    { id: 'routes', label: 'Routes', href: '#/config/routes' },
    { id: 'upstreams', label: 'Upstreams', href: '#/config/upstreams' },
    { id: 'certificates', label: 'From files', href: '#/config/certificates' },
    { id: 'acme', label: 'Managed (ACME)', href: '#/config/acme' },
    { id: 'listeners', label: 'Listeners', href: '#/config/listeners' },
    { id: 'tcp', label: 'TCP routes', href: '#/config/tcp' },
    { id: 'udp', label: 'UDP routes', href: '#/config/udp' },
    { id: 'versions', label: 'History', href: '#/config/versions' },
    { id: 'settings', label: 'Settings', href: '#/config/settings' },
    { id: 'sets', label: 'Middleware sets', href: '#/config/sets' },
    { id: 'json', label: 'JSON (advanced)', href: '#/config/json' },
  ];
  // The page is named after what it edits; every tab changes the same draft.
  const TITLES: Record<string, { title: string; description: string }> = {
    routes: { title: 'Routes', description: 'Which host names and paths go where.' },
    upstreams: { title: 'Upstreams', description: 'The servers requests are sent to, and how their health is checked.' },
    certificates: { title: 'Certificates', description: 'Certificates loaded from files, chosen by host name.' },
    acme: { title: 'Certificates', description: 'Certificates the gateway requests and renews from an ACME authority.' },
    listeners: { title: 'Listeners', description: 'The addresses and ports the gateway accepts connections on.' },
    tcp: { title: 'Listeners', description: 'TCP routes: connections passed on by TLS server name, without HTTP.' },
    udp: { title: 'Listeners', description: 'UDP routes: datagrams passed on, and their answers back.' },
    versions: { title: 'History and rollback', description: 'Every applied version, who applied it and why. Roll back to any version that ran.' },
    settings: { title: 'Gateway settings', description: 'Limits, timeouts and other settings of the whole gateway.' },
    sets: { title: 'Gateway settings', description: 'Middleware sets: named groups of middlewares that routes share.' },
    json: { title: 'Gateway settings', description: 'The whole configuration as JSON, for what the forms do not cover.' },
  };
  const active = $derived(tabs.find((t) => t.id === router.sub)?.id ?? 'routes');
  const heading = $derived(TITLES[active] ?? TITLES.routes!);
  // The sidebar opens each section; only sections with more than one tab show a tab strip.
  const FAMILIES = [['certificates', 'acme'], ['listeners', 'tcp', 'udp'], ['settings', 'sets', 'json']];
  const family = $derived(tabs.filter((t) => FAMILIES.find((f) => f.includes(active))?.includes(t.id)));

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

  let reviewOpen = $state(false);
  let note = $state('');
  /** After a refused apply: the version the gateway was confirmed to be serving still. */
  let stillServing = $state<number | null>(null);

  function openReview() {
    note = '';
    draft.applyError = '';
    stillServing = null;
    reviewOpen = true;
  }
  async function apply(e: SubmitEvent) {
    e.preventDefault();
    const base = draft.base;
    const v = await draft.apply(note.trim());
    if (v !== null) {
      reviewOpen = false;
      toast(`Applied as version ${v}.`);
      return;
    }
    // Nothing went live: say which version still serves only once the panel confirms it.
    try {
      const now = await api.config();
      stillServing = now.version !== null && now.version === base ? now.version : null;
    } catch {
      stillServing = null;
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

  const lines = $derived(reviewOpen ? changeLines(draft.saved, draft.doc) : []);
  const problems = $derived(draft.check.state === 'bad' ? (draft.check.errors ?? []).map((e) => ({ ...errorPlace(e.path, draft.doc), message: e.message })) : []);
  const diff = $derived.by(() => {
    if (!reviewOpen) return { rows: [], stat: { added: 0, removed: 0 } };
    const ops = diffLines(draft.savedText, draft.text);
    return { rows: collapseDiff(ops), stat: changedLines(ops) };
  });
  const canApply = $derived(canWrite && draft.dirty && draft.usable && draft.check.state !== 'bad' && !draft.busy);

  // Unapplied edits live only in this page: leaving it (a link elsewhere, closing the tab)
  // would drop them silently, so ask first.
  // Leaving Configuration with unapplied edits asks first, however the address changes.
  $effect(() =>
    router.guard({
      blocks: (hash) => draft.dirty && !hash.startsWith('#/config'),
      confirm: () => confirmAction({ title: 'Leave with unapplied edits?', message: 'The draft has changes that are not applied. Leaving this page discards them.', confirmLabel: 'Discard and leave', danger: true }),
    }),
  );
</script>

<svelte:window
  onbeforeunload={(e) => {
    if (draft.dirty) e.preventDefault();
  }}
/>

{#snippet loading()}<PageState kind="loading" />{/snippet}
{#snippet failed()}<PageState kind="error" message="Could not load this tab. Reload to try again." />{/snippet}

<PageHeader title={heading.title} description={heading.description} crumbs={[{ label: 'Configuration', href: '#/config/routes' }]}>
  {#snippet meta()}
    <span>Running version <strong class="font-semibold text-fg tabular-nums">{draft.base ?? 'none'}</strong></span>
    <span>Edits stay in a draft until you review and apply them.</span>
  {/snippet}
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

    {#if family.length > 1}<Tabs items={family} current={active} label="{heading.title} sections" prefix="cfg" />{/if}
    <div id="cfg-panel" role={family.length > 1 ? 'tabpanel' : undefined} aria-labelledby={family.length > 1 ? `cfg-${active}` : undefined}>
      <!-- Each tab is its own chunk: the editor, schema completion and forms load when opened. -->
      {#if active === 'json'}{#await import('./config/JsonTab.svelte')}{@render loading()}{:then m}<m.default {draft} {canWrite} />{:catch}{@render failed()}{/await}
      {:else if active === 'upstreams'}{#await import('./config/UpstreamsTab.svelte')}{@render loading()}{:then m}<m.default {draft} {canWrite} />{:catch}{@render failed()}{/await}
      {:else if active === 'acme'}{#await import('./config/AcmeTab.svelte')}{@render loading()}{:then m}<m.default {draft} {canWrite} />{:catch}{@render failed()}{/await}
      {:else if active === 'certificates'}{#await import('./config/CertificatesTab.svelte')}{@render loading()}{:then m}<m.default {draft} {canWrite} />{:catch}{@render failed()}{/await}
      {:else if active === 'listeners'}{#await import('./config/ListenersTab.svelte')}{@render loading()}{:then m}<m.default {draft} {canWrite} />{:catch}{@render failed()}{/await}
      {:else if active === 'tcp'}{#await import('./config/TcpRoutesTab.svelte')}{@render loading()}{:then m}<m.default {draft} {canWrite} />{:catch}{@render failed()}{/await}
      {:else if active === 'udp'}{#await import('./config/UdpRoutesTab.svelte')}{@render loading()}{:then m}<m.default {draft} {canWrite} />{:catch}{@render failed()}{/await}
      {:else if active === 'sets'}{#await import('./config/SetsTab.svelte')}{@render loading()}{:then m}<m.default {draft} {canWrite} />{:catch}{@render failed()}{/await}
      {:else if active === 'settings'}{#await import('./config/SettingsTab.svelte')}{@render loading()}{:then m}<m.default {draft} {canWrite} />{:catch}{@render failed()}{/await}
      {:else if active === 'versions'}{#await import('./config/VersionsTab.svelte')}{@render loading()}{:then m}<m.default {draft} {versions} {canWrite} />{:catch}{@render failed()}{/await}
      {:else}{#await import('./config/RoutesTab.svelte')}{@render loading()}{:then m}<m.default {draft} {canWrite} />{:catch}{@render failed()}{/await}{/if}
    </div>

    {#if draft.dirty}
      {const bad = $derived(!!draft.problem || draft.check.state === 'bad')}
      <div class="sticky bottom-3 z-20 rounded-xl border bg-raised px-4 py-3 shadow-pop {bad ? 'border-bad/40' : 'border-line-strong'}" role="region" aria-label="Unsaved changes">
        <div class="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
          <div class="min-w-0">
            <p class="font-semibold">
              {#if draft.changes.total > 0}{draft.changes.total} unsaved {draft.changes.total === 1 ? 'change' : 'changes'}&nbsp;<span class="font-normal text-muted">({draft.changes.text})</span>{:else if draft.problem}Unsaved edits{:else}Unsaved edits&nbsp;<span class="font-normal text-muted">(formatting only)</span>{/if}
            </p>
            <p class="flex items-center gap-1.5 text-[13px] {bad ? 'text-bad' : draft.check.state === 'ok' ? 'text-ok' : 'text-muted'}" role="status">
              {#if draft.problem}<Icon name="alert" class="size-3.5" />The JSON has an error at line {draft.problem.line}. Nothing is applied while it does.
              {:else if draft.check.state === 'bad'}<Icon name="alert" class="size-3.5" />The gateway would refuse this draft. Nothing is applied; version {draft.base ?? 'none'} keeps serving.
              {:else if draft.check.state === 'ok'}<Icon name="check" class="size-3.5" />Checked: the gateway accepts this configuration.
              {:else}<span class="spinner size-3.5!" aria-hidden="true"></span>Checking with the gateway…{/if}
            </p>
          </div>
          <div class="flex flex-wrap gap-2">
            <button class="btn btn-sm" onclick={discard}>Discard</button>
            <button class="btn btn-sm {canWrite ? 'btn-primary' : ''}" onclick={openReview}>{canWrite ? 'Review and apply…' : 'Review changes'}</button>
          </div>
        </div>
        {#if draft.check.state === 'bad'}
          <ul class="mt-2 flex flex-col gap-1 border-t border-line pt-2 text-[13px]" aria-label="Problems">
            {#each problems.slice(0, 5) as p, i (i)}
              <li><a class="font-medium underline-offset-2 hover:underline" href="#/config/{p.tab}">{p.label}</a>{#if p.field}<code class="mono ml-1 text-muted">{p.field}</code>{/if}<span class="text-muted">:</span> {p.message}</li>
            {:else}
              <li>{draft.check.message}</li>
            {/each}
            {#if problems.length > 5}<li class="text-muted">… and {problems.length - 5} more</li>{/if}
            {#if draft.check.hint}<li class="text-muted">{draft.check.hint}</li>{/if}
          </ul>
        {/if}
      </div>
    {/if}
  </div>
{/if}

<Modal bind:open={reviewOpen} size="lg" title={canWrite ? 'Review and apply' : 'Review changes'} description="Compared with the running configuration, version {draft.base ?? 'none'}. Nothing goes live until you apply.">
  <form class="flex flex-col gap-4" onsubmit={apply} novalidate>
    <section aria-labelledby="rv-what">
      <h3 id="rv-what" class="mb-1.5 text-[14px] font-semibold">What changes</h3>
      {#if lines.length}
        <ul class="flex flex-col divide-y divide-line rounded-lg border border-line">
          {#each lines as l, i (i)}
            <li class="flex items-center gap-3 px-3 py-2">
              <StatusBadge tone={l.op === 'removed' ? 'bad' : l.op === 'added' ? 'ok' : 'warn'} text={l.op} />
              <span class="min-w-0 flex-1"><span class="block truncate">{l.what}</span>{#if l.detail}<span class="block text-[13px] text-muted [overflow-wrap:anywhere]">{l.detail}</span>{/if}</span>
            </li>
          {/each}
        </ul>
      {:else}
        <p class="text-muted">Formatting only: the gateway would run the same configuration.</p>
      {/if}
    </section>

    <section aria-labelledby="rv-check">
      <h3 id="rv-check" class="mb-1.5 text-[14px] font-semibold">Check</h3>
      {#if draft.problem}
        <p class="text-bad" role="alert">The JSON has an error at line {draft.problem.line}: {draft.problem.message}</p>
      {:else if draft.check.state === 'bad'}
        <div class="rounded-lg border border-bad/30 bg-bad-soft px-3 py-2.5" role="alert">
          <p class="font-medium text-bad">The gateway would refuse this draft. Nothing is applied; version {draft.base ?? 'none'} keeps serving.</p>
          <ul class="mt-1 list-disc pl-5">
            {#each problems as p, i (i)}<li><a class="font-medium underline underline-offset-2" href="#/config/{p.tab}" onclick={() => (reviewOpen = false)}>{p.label}</a>{#if p.field}<code class="mono ml-1 text-muted">{p.field}</code>{/if}: {p.message}</li>{:else}<li>{draft.check.message}</li>{/each}
          </ul>
          {#if draft.check.hint}<p class="mt-1 text-muted">{draft.check.hint}</p>{/if}
        </div>
      {:else if draft.check.state === 'ok'}
        <p class="flex items-center gap-1.5 text-ok"><Icon name="check" />The gateway accepts this configuration.</p>
      {:else}
        <p class="flex items-center gap-1.5 text-muted" role="status"><span class="spinner" aria-hidden="true"></span>Checking with the gateway…</p>
      {/if}
    </section>

    <details class="group rounded-lg border border-line">
      <summary class="flex cursor-pointer items-center justify-between gap-2 rounded-lg px-3 py-2 text-[14px] font-medium hover:bg-hover">
        <span>Line diff <span class="font-normal text-muted">({diff.stat.added} added, {diff.stat.removed} removed)</span></span>
        <Icon name="chevron" class="size-4 text-muted transition-transform group-open:rotate-180" />
      </summary>
      {#if diff.stat.added + diff.stat.removed === 0}
        <p class="px-3 pb-3 text-muted">No differences.</p>
      {:else}
        <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
        <div class="max-h-[40vh] overflow-auto border-t border-line bg-sunken font-mono text-[13px] leading-normal" role="region" aria-label="Line diff" tabindex="0">
          {#each diff.rows as r, i (i)}
            {#if r.op === 'skip'}
              <div class="px-3 whitespace-pre text-faint">… {r.count} unchanged lines</div>
            {:else}
              <div class="px-3 whitespace-pre {r.op === 'add' ? 'bg-ok/15' : r.op === 'del' ? 'bg-bad/15' : ''}">{r.op === 'add' ? '+ ' : r.op === 'del' ? '- ' : '  '}{r.text}</div>
            {/if}
          {/each}
        </div>
      {/if}
    </details>

    {#if canWrite}
      <Field id="cfg-note" label="Note" hint="What changed and why (optional). It is shown in History.">
        <input id="cfg-note" class="input" bind:value={note} maxlength="200" autocomplete="off" />
      </Field>
      {#if draft.applyError}
        <div class="rounded-lg border border-bad/30 bg-bad-soft px-3 py-2.5" role="alert">
          <p class="font-medium text-bad">Not applied: {draft.applyError}</p>
          {#if stillServing !== null}<p class="text-muted">Version {stillServing} is still serving; nothing changed.</p>{/if}
        </div>
      {/if}
    {/if}
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (reviewOpen = false)}>{canWrite ? 'Cancel' : 'Close'}</button>
      {#if canWrite}<button type="submit" class="btn btn-primary" disabled={!canApply} aria-busy={draft.busy}>{#if draft.busy}<span class="spinner" aria-hidden="true"></span>{/if}Apply now</button>{/if}
    </div>
  </form>
</Modal>
