<script lang="ts">
  import { onMount } from 'svelte';
  import CopyButton from '../components/CopyButton.svelte';
  import DataTable from '../components/DataTable.svelte';
  import ErrorBanner from '../components/ErrorBanner.svelte';
  import Field from '../components/Field.svelte';
  import Modal from '../components/Modal.svelte';
  import PageHeader from '../components/PageHeader.svelte';
  import PageState from '../components/PageState.svelte';
  import StatusBadge from '../components/StatusBadge.svelte';
  import { api, errorMessage } from '../lib/api';
  import { confirmAction, toast } from '../lib/dialogs.svelte';
  import { ConfigDraft } from '../lib/draft.svelte';
  import { routeRedirect } from '../lib/forms';
  import { relative } from '../lib/format';
  import { str, strs, type Item } from '../lib/gwconfig';
  import { Loader } from '../lib/loader.svelte';
  import { session } from '../lib/session.svelte';
  import { ARCHIVE_TYPES, bytes, routesFor, routesOfSite, serveRelease, shortDigest, siteFolder, siteNameProblem, type SiteList, type SiteRelease } from '../lib/sites';
  import type { Column } from '../lib/table';

  // Static sites uploaded as archives. A release never changes once unpacked; a static route
  // serves one by its root, so switching releases or rolling back is a configuration version.
  const found = new Loader<SiteList>(() => api.sites());
  const draft = new ConfigDraft();
  onMount(() => {
    void found.run();
    void draft.load();
  });
  const canWrite = $derived(session.can('config_write'));
  const TURN_ON = 'sudo ployrix-gateway-installer site-uploads --on';

  let uploadOpen = $state(false);
  let siteName = $state('');
  let file = $state<File | null>(null);
  let tried = $state(false);
  let busy = $state(false);
  let error = $state('');
  const nameProblem = $derived(siteNameProblem(siteName));
  const fileProblem = $derived(file ? (found.data?.limits && file.size > found.data.limits.archive_bytes ? `Larger than ${bytes(found.data.limits.archive_bytes)}.` : undefined) : 'Choose a .tar.gz, .tar or .zip archive.');

  function openUpload(name = '') {
    siteName = name;
    file = null;
    tried = false;
    error = '';
    uploadOpen = true;
  }

  /** While the field names an archive, the browser says nothing when the same one, made anew, is chosen again. */
  function forget(e: Event & { currentTarget: HTMLInputElement }) {
    e.currentTarget.value = '';
    file = null;
  }

  async function upload(e: SubmitEvent) {
    e.preventDefault();
    tried = true;
    if (nameProblem || fileProblem || !file) return;
    busy = true;
    error = '';
    const site = siteName;
    try {
      const r = await api.siteUpload(site, file);
      uploadOpen = false;
      toast(`Release ${r.id} of ${site}: ${r.files} files, ${bytes(r.bytes)}${r.skipped ? `, ${r.skipped} hidden entries left out` : ''}.`);
      await found.run();
    } catch (err) {
      error = errorMessage(err);
    } finally {
      busy = false;
    }
  }

  // Serving a release: a route of the configuration gets its root, applied as a new version.
  let serveOpen = $state(false);
  let serving = $state<{ site: string; release: SiteRelease } | null>(null);
  let routeId = $state('');
  let serveError = $state('');
  const choices = $derived(serving ? routesFor(draft.doc, siteFolder(serving.release)) : []);
  /** Where a route sends every request before its files are asked for; ''. */
  const away = (r: Item | undefined) => str(routeRedirect(r ?? {}) ?? {}, 'to');

  function openServe(site: string, release: SiteRelease) {
    serving = { site, release };
    serveError = '';
    routeId = str(routesOfSite(draft.doc, siteFolder(release))[0] ?? choices[0] ?? {}, 'id');
    serveOpen = true;
  }

  async function serve(e: SubmitEvent) {
    e.preventDefault();
    if (!serving || !draft.doc || routeId === '') return;
    busy = true;
    serveError = '';
    const { site, release } = serving;
    const route = routeId;
    const to = away(choices.find((r) => str(r, 'id') === route));
    draft.setDoc(serveRelease(draft.doc, route, release.root));
    const v = await draft.apply(`serve ${site} release ${release.id} on route ${route}`);
    busy = false;
    if (v === null) {
      serveError = draft.conflict ? 'The configuration changed meanwhile. Reload the page and try again.' : draft.applyError;
      await draft.load();
      return;
    }
    serveOpen = false;
    toast(`Route ${route} ${to ? 'has' : 'serves'} ${site} ${release.id} (version ${v})${to ? `, and still redirects to ${to}` : ''}. Go back under History and rollback.`);
    await found.run();
  }

  async function removeRelease(site: string, r: SiteRelease) {
    const ok = await confirmAction({ title: `Delete release ${r.id}?`, message: `Its ${r.files} files are removed from the sites folder. A configuration version that serves it can no longer be applied.`, confirmLabel: 'Delete release', danger: true });
    if (!ok) return;
    try {
      await api.siteReleaseDelete(site, r.id);
      toast(`Deleted release ${r.id}.`);
    } catch (err) {
      toast(errorMessage(err), 'error');
    }
    await found.run();
  }

  async function removeSite(site: string) {
    const ok = await confirmAction({ title: `Delete site ${site}?`, message: 'All its releases are removed from the sites folder.', confirmLabel: 'Delete site', danger: true });
    if (!ok) return;
    try {
      await api.siteDelete(site);
      toast(`Deleted site ${site}.`);
    } catch (err) {
      toast(errorMessage(err), 'error');
    }
    await found.run();
  }

  const cols: Column<SiteRelease>[] = [
    { id: 'id', label: 'Release', sort: (r) => r.id },
    { id: 'when', label: 'Uploaded', sort: (r) => r.created, class: 'hidden md:table-cell whitespace-nowrap' },
    { id: 'size', label: 'Files', sort: (r) => r.bytes },
    { id: 'state', label: 'State', sort: (r) => (r.served ? 0 : 1), class: 'whitespace-nowrap' },
    { id: 'actions', label: '', end: true },
  ];
</script>

<PageHeader title="Static sites" description="Upload a site as an archive; each upload is a release that never changes. A static route serves one release, so switching or rolling back is a configuration version." />

{#if found.error}
  <ErrorBanner message={errorMessage(found.error)} />
{:else if !found.data}
  <PageState kind="loading" />
{:else if !found.data.enabled}
  <PageState kind="empty" title="Site uploads are off" message="To turn them on, run on the server:">
    <div class="mt-2 flex flex-wrap items-center justify-center gap-2"><code class="mono rounded-md border border-line bg-sunken px-2 py-1">{TURN_ON}</code><CopyButton text={TURN_ON} what="Command copied" /></div>
    <p class="mt-3 max-w-prose text-[13.5px] text-muted">Uploads are unpacked in a folder of their own and served only as static files, never run. A panel set up without the installer takes <span class="mono">--sites-dir</span> and a folder that the gateway can read.</p>
  </PageState>
{:else}
  <div class="mb-3 flex flex-wrap items-center justify-between gap-2 text-sm">
    <span class="text-muted">{found.data.sites.length} {found.data.sites.length === 1 ? 'site' : 'sites'}{found.data.limits ? ` · archives up to ${bytes(found.data.limits.archive_bytes)}, ${found.data.limits.releases} releases per site` : ''}</span>
    <span class="inline-flex gap-1.5">
      <button class="btn btn-sm" onclick={() => void found.run()}>Reload</button>
      {#if canWrite}<button class="btn btn-sm btn-primary" onclick={() => openUpload()}>Upload release</button>{/if}
    </span>
  </div>
  {#if found.data.sites.length === 0}
    <PageState kind="empty" title="No sites yet" message="Upload a .tar.gz, .tar or .zip of the built site (for example the dist folder). Links, devices and names outside the archive refuse the upload; hidden files are left out." />
  {/if}
  {#each found.data.sites as site (site.name)}
    {const served = $derived(site.releases.filter((r) => r.served).length)}
    <section class="mb-5" aria-labelledby="site-{site.name}">
      <div class="mb-1.5 flex flex-wrap items-center justify-between gap-2">
        <h2 id="site-{site.name}" class="mono text-[14px] font-semibold">{site.name} <span class="font-normal text-muted">{site.releases.length} {site.releases.length === 1 ? 'release' : 'releases'}{served ? ', served' : ''}</span></h2>
        {#if canWrite}
          <span class="inline-flex gap-1.5">
            <button class="btn btn-sm" onclick={() => openUpload(site.name)}>Upload release</button>
            <button class="btn btn-sm" onclick={() => void removeSite(site.name)} disabled={served > 0} title={served ? 'A route serves this site' : undefined}>Delete site</button>
          </span>
        {/if}
      </div>
      <DataTable label="Releases of {site.name}" rows={site.releases} columns={cols} key={(r) => r.id} text={(r) => `${r.id} ${r.by}`} empty={{ title: 'No releases', text: 'Upload an archive to make the first one.' }}>
        {#snippet cell(r, c)}
          {#if c.id === 'id'}<span class="mono whitespace-nowrap">{r.id}</span>{#if shortDigest(r.content_digest)}<span class="mono block text-xs text-muted" title="Content digest (verified on every node before it serves the release): {r.content_digest}">{shortDigest(r.content_digest)}</span>{/if}{#if r.stripped}<span class="block text-xs text-muted">from {r.stripped}</span>{/if}
          {:else if c.id === 'when'}<span title={new Date(r.created * 1000).toISOString()}>{relative(r.created)}</span>{#if r.by}<span class="block text-xs text-muted">by {r.by}</span>{/if}
          {:else if c.id === 'size'}<span class="mono">{r.files}</span> <span class="text-muted">· {bytes(r.bytes)}</span>
          {:else if c.id === 'state'}{#if r.served}<StatusBadge tone="ok" text="served" />{:else}<span class="text-muted">not served</span>{/if}
          {:else if canWrite}
            <span class="inline-flex gap-1.5">
              <button class="btn btn-sm" onclick={() => openServe(site.name, r)} disabled={!draft.doc} aria-label="Serve release {r.id} of {site.name}">Serve…</button>
              <button class="btn btn-sm btn-danger" onclick={() => void removeRelease(site.name, r)} disabled={r.served} title={r.served ? 'Served by a route: serve another release first' : undefined} aria-label="Delete release {r.id}">Delete</button>
            </span>
          {/if}
        {/snippet}
      </DataTable>
    </section>
  {/each}
{/if}

<Modal bind:open={uploadOpen} title="Upload a release" description="The archive is unpacked into a new release. Nothing is served until a route points at it.">
  <form class="flex flex-col gap-3.5" onsubmit={upload} novalidate>
    <Field id="site-name" label="Site" error={tried ? nameProblem : undefined} hint="Lower-case letters, digits and '-'. A new name creates the site.">
      <input id="site-name" class="input mono" bind:value={siteName} autocomplete="off" aria-invalid={tried && !!nameProblem} />
    </Field>
    <Field id="site-file" label="Archive" error={tried ? fileProblem : undefined} hint="A .tar.gz, .tar or .zip of the built site. One top-level folder (dist/) is unpacked as the site itself.">
      <input id="site-file" class="input" type="file" accept={ARCHIVE_TYPES} onclick={forget} onchange={(e) => (file = (e.currentTarget as HTMLInputElement).files?.[0] ?? null)} aria-invalid={tried && !!fileProblem} />
    </Field>
    <ErrorBanner message={error} />
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (uploadOpen = false)} disabled={busy}>Cancel</button>
      <button type="submit" class="btn btn-primary" disabled={busy}>{busy ? 'Uploading…' : 'Upload'}</button>
    </div>
  </form>
</Modal>

<Modal bind:open={serveOpen} title="Serve release {serving?.release.id ?? ''}" description="The route's root becomes this release and the configuration is applied as a new version.">
  <form class="flex flex-col gap-3.5" onsubmit={serve} novalidate>
    {#if choices.length === 0}
      <p class="text-sm text-muted">No static route yet. Add one under Routes with the action "Static files"; any root will do, then serve the release on it here.</p>
    {:else}
      <Field id="serve-route" label="Route">
        <select id="serve-route" class="input mono" bind:value={routeId}>
          {#each choices as r (str(r, 'id'))}<option value={str(r, 'id')}>{str(r, 'id')} · {strs(r, 'hosts').join(', ')}{away(r) ? ` · only redirects to ${away(r)}` : ''}</option>{/each}
        </select>
      </Field>
    {/if}
    <ErrorBanner message={serveError} />
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (serveOpen = false)} disabled={busy}>Cancel</button>
      <button type="submit" class="btn btn-primary" disabled={busy || choices.length === 0 || !canWrite}>{busy ? 'Applying…' : 'Serve and apply'}</button>
    </div>
  </form>
</Modal>
