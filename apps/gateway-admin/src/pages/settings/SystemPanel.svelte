<script lang="ts">
  import { onMount } from 'svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Field from '../../components/Field.svelte';
  import Icon from '../../components/Icon.svelte';
  import PanelState from '../../components/PanelState.svelte';
  import Panel from '../../components/Panel.svelte';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import { api, errorMessage } from '../../lib/api';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import { dateTime } from '../../lib/format';
  import { Loader } from '../../lib/loader.svelte';
  import {
    DOCKER_SOCKET, POLL_MS, actionLabel, blankSources, formToSources, isBusy, lastResult, phaseOf, progressText, sourcesLabel, sourcesToForm,
    statusTone, usesLocalSocket, validateSources, versionChanged, watchState, type SourceKind, type SourcesForm,
  } from '../../lib/system';
  import type { SystemInfo, SystemManaged, UpdateCheck } from '../../lib/types';

  const loader = new Loader<SystemInfo>(() => api.system());
  const info = $derived(loader.data);

  // Following an operation: the panel itself restarts during an upgrade, so failing requests are expected.
  interface Watch {
    start: number;
    sawBusy: boolean;
    before: { installed: string; panel: string };
  }
  let watch = $state<Watch | null>(null);
  let gaveUp = $state(false);
  const polling = $derived(!gaveUp && (watch !== null || isBusy(info)));
  const reconnecting = $derived(watch !== null && loader.error !== null);

  function begin() {
    gaveUp = false;
    const i = loader.data;
    watch = { start: Date.now(), sawBusy: false, before: { installed: i?.managed ? i.installed_version : '', panel: i?.panel_version ?? '' } };
  }

  async function tick() {
    await loader.run(true);
    const i = loader.data;
    if (!watch) {
      if (isBusy(i)) begin();
      return;
    }
    const state = watchState(loader.error !== null, watch.start, Date.now());
    if (state === 'gave-up') {
      gaveUp = true;
      watch = null;
      return;
    }
    if (loader.error !== null || !i?.managed) return;
    if (isBusy(i)) watch.sawBusy = true;
    else if (watch.sawBusy || Date.now() - watch.start > 8000) {
      const changed = versionChanged(watch.before, i);
      watch = null;
      // A new panel bundle is loaded by a full reload.
      if (changed) location.reload();
    }
  }

  $effect(() => {
    if (!polling) return;
    const t = setInterval(() => void tick(), POLL_MS);
    return () => clearInterval(t);
  });

  let form = $state<SourcesForm>(blankSources());
  const errors = $derived(validateSources(form));
  let formError = $state('');
  let busy = $state(false);
  let check = $state<UpdateCheck | null>(null);
  let checkError = $state('');
  let checking = $state(false);

  onMount(async () => {
    await loader.run();
    const i = loader.data;
    if (i?.managed) {
      form = sourcesToForm(i.sources);
      if (isBusy(i)) begin();
    }
  });

  const canAct = (i: SystemManaged) => i.can_manage && phaseOf(i) === 'idle' && watch === null;

  async function checkUpdates() {
    checking = true;
    checkError = '';
    try {
      check = await api.checkUpdate();
    } catch (e) {
      check = null;
      checkError = errorMessage(e);
    } finally {
      checking = false;
    }
  }

  async function install(version: string) {
    const ok = await confirmAction({
      title: `Install ${version}?`,
      message: 'The gateway and this panel restart, so the panel is unavailable for a short while. If the new version does not pass its health check, the previous version is restored automatically.',
      confirmLabel: `Install ${version}`,
    });
    if (!ok) return;
    await run(() => api.applyUpdate(version), 'The update was accepted.');
  }

  async function restart() {
    const ok = await confirmAction({ title: 'Restart the gateway?', message: 'The gateway restarts and drops its open connections for a moment. The panel stays up.', confirmLabel: 'Restart gateway', danger: true });
    if (!ok) return;
    await run(() => api.restartGateway(), 'Restart requested.');
  }

  async function saveSources(e: SubmitEvent) {
    e.preventDefault();
    formError = '';
    if (Object.keys(errors).length) return void (formError = 'Fix the highlighted fields first.');
    if (usesLocalSocket(form)) {
      const ok = await confirmAction({
        title: 'Give the gateway access to the Docker socket?',
        message: 'Access to the Docker socket is equivalent to root on this server. Prefer a socket proxy or a tcp:// endpoint with TLS.',
        confirmLabel: 'Use the socket',
        danger: true,
      });
      if (!ok) return;
    }
    await run(() => api.saveSources(formToSources(form)), 'Route sources are being changed.', true);
  }

  async function run(fn: () => Promise<unknown>, message: string, inForm = false) {
    busy = true;
    if (inForm) formError = '';
    try {
      await fn();
      toast(message);
      begin();
      await loader.run(true);
    } catch (e) {
      if (inForm) formError = errorMessage(e);
      else toast(errorMessage(e), 'error');
    } finally {
      busy = false;
    }
  }

  const KINDS: { id: SourceKind; label: string }[] = [
    { id: 'none', label: 'None' },
    { id: 'docker', label: 'Docker' },
    { id: 'consul', label: 'Consul' },
    { id: 'nomad', label: 'Nomad' },
  ];
  function setKind(k: SourceKind) {
    form = { ...form, kind: k };
    formError = '';
  }
  const showErr = (k: keyof SourcesForm) => (form.kind === 'none' ? '' : (errors[k] ?? ''));
</script>

<div class="flex flex-col gap-4">
  <PanelState {loader} what="the system status">
    {#snippet children(i)}
      {#if !i.managed}
        <Panel title="Version" description="This panel was not installed with the installer.">
          <dl class="facts">
            <dt>Panel version</dt><dd class="mono">{i.panel_version}</dd>
          </dl>
          <p class="mt-3 text-muted">Updates, route sources and restarts are done by hand on the server: run the installer again (<code class="mono">ployrix-gateway-installer</code>) to update, and change the gateway's command line or unit to change its sources.</p>
        </Panel>
      {:else}
        {const last = $derived(lastResult(i))}
        {#if !i.can_manage}
          <div class="flex items-start gap-2 rounded-lg border border-line bg-sunken px-3 py-2.5 text-sm text-muted" role="status">
            <Icon name="info" class="mt-0.5 size-4" /><span>Only owners can update or change the host. You can see its state here.</span>
          </div>
        {/if}

        {#if reconnecting}
          <div class="flex items-start gap-2 rounded-lg border border-line bg-sunken px-3 py-2.5 text-sm" role="status">
            <Icon name="refresh" class="mt-0.5 size-4 animate-spin" /><span>The panel is restarting, reconnecting…</span>
          </div>
        {:else if gaveUp && isBusy(i)}
          <ErrorBanner message="The operation is taking longer than 10 minutes. Check the server; reload this page to follow it again." />
        {/if}

        {#if phaseOf(i) !== 'idle'}
          <div class="flex items-center gap-2 rounded-lg border border-line px-3 py-2.5" role="status" aria-live="polite">
            <StatusBadge tone="busy" text="In progress" /><span class="min-w-0 break-words">{progressText(i)}</span>
          </div>
        {/if}

        <Panel title="Version" description="What is installed on this server.">
          {#snippet actions()}
            {#if i.update_source && i.can_manage}
              <button class="btn btn-sm" onclick={checkUpdates} disabled={checking || !canAct(i)}><Icon name="refresh" class="size-3.5" />{checking ? 'Checking…' : 'Check for updates'}</button>
            {/if}
          {/snippet}
          <dl class="facts">
            <dt>Installed</dt><dd class="mono">{i.installed_version}</dd>
            <dt>Panel</dt><dd class="mono">{i.panel_version}</dd>
            <dt>Update source</dt>
            <dd>{#if i.update_source}<span class="mono break-all">{i.update_source.url}</span> <span class="text-muted">(signed releases)</span>{:else}<span class="text-muted">Not configured: set it with the installer.</span>{/if}</dd>
          </dl>
          <ErrorBanner message={checkError} />
          {#if check}
            <div class="mt-4 border-t border-line pt-4">
              {#if check.newer}
                <div class="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <p class="font-medium">Version <span class="mono">{check.latest}</span> is available</p>
                    <p class="text-xs text-muted">{check.released ? `Released ${check.released}` : 'Release date unknown'}</p>
                  </div>
                  {#if i.can_manage}<button class="btn btn-primary" onclick={() => install(check!.latest)} disabled={busy || !canAct(i)}>Install {check.latest}</button>{/if}
                </div>
                {#if check.notes}<pre class="mono mt-3 max-h-60 overflow-auto rounded-lg border border-line bg-sunken p-3 text-[13px] whitespace-pre-wrap">{check.notes}</pre>{/if}
              {:else}
                <p class="flex items-center gap-1.5"><Icon name="check" class="size-4" />You are up to date (<span class="mono">{check.installed}</span>; latest <span class="mono">{check.latest}</span>).</p>
              {/if}
            </div>
          {/if}
        </Panel>

        {#if last}
          <Panel title="Last operation">
            <div class="flex flex-col gap-1">
              <StatusBadge tone={last.ok ? 'ok' : 'bad'} text={last.title} />
              <p class="break-words {last.ok ? 'text-muted' : 'text-bad'}">{last.message}</p>
              <p class="text-xs text-muted tabular-nums">{dateTime(last.at)}</p>
            </div>
          </Panel>
        {/if}

        <Panel title="Route sources" description="Where the gateway discovers routes besides its configuration. Current: {sourcesLabel(i.sources)}.">
          <form class="flex max-w-xl flex-col gap-3.5" onsubmit={saveSources} novalidate>
            <div class="flex flex-wrap gap-1.5" role="radiogroup" aria-label="Source">
              {#each KINDS as k (k.id)}
                <button type="button" role="radio" aria-checked={form.kind === k.id} class="btn btn-sm {form.kind === k.id ? 'btn-primary' : ''}" disabled={!i.can_manage} onclick={() => setKind(k.id)}>{k.label}</button>
              {/each}
            </div>

            {#if form.kind === 'none'}
              <p class="text-muted">The gateway serves only the routes in its configuration.</p>
            {:else if form.kind === 'docker'}
              <p class="text-muted">Containers (or Swarm services) label their routes; the gateway watches the engine and picks them up.</p>
              <Field id="sys-endpoint" label="Docker endpoint" error={showErr('endpoint')} hint="unix:///var/run/docker.sock or tcp://host:port">
                <input id="sys-endpoint" class="input mono" bind:value={form.endpoint} placeholder={DOCKER_SOCKET} disabled={!i.can_manage} />
              </Field>
              {#if usesLocalSocket(form)}
                <div class="flex items-start gap-2 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5 text-sm text-warn" role="alert">
                  <Icon name="alert" class="mt-0.5 size-4" />
                  <span>Access to the Docker socket is equivalent to root on this server. Put a socket proxy in front of it, or use a <span class="mono">tcp://</span> endpoint with TLS.</span>
                </div>
              {/if}
              <label class="flex items-center gap-2"><input type="checkbox" bind:checked={form.swarm} disabled={!i.can_manage} />Swarm services (labels in <span class="mono">deploy.labels</span>) instead of containers</label>
              <Field id="sys-network" label="Network (optional)" error={showErr('network')} hint="The Docker network the gateway reaches containers on.">
                <input id="sys-network" class="input mono" bind:value={form.network} disabled={!i.can_manage} />
              </Field>
              <Field id="sys-constraints" label="Constraints (optional)" error={showErr('constraints')} hint="One label=value per line; only matching containers are used (at most 16).">
                <textarea id="sys-constraints" class="input mono" rows="2" bind:value={form.constraints} disabled={!i.can_manage}></textarea>
              </Field>
              <Field id="sys-hosts" label="Allowed hosts (optional)" error={showErr('allowHosts')} hint="Hosts labels may claim: example.com or *.example.com, one per line (at most 64). Empty: any host.">
                <textarea id="sys-hosts" class="input mono" rows="2" bind:value={form.allowHosts} disabled={!i.can_manage}></textarea>
              </Field>
              <div class="grid gap-3 sm:grid-cols-3">
                <Field id="sys-tlsca" label="TLS CA" error={showErr('tlsCa')}><input id="sys-tlsca" class="input mono" bind:value={form.tlsCa} placeholder="/etc/…/ca.pem" disabled={!i.can_manage} /></Field>
                <Field id="sys-tlscert" label="TLS certificate" error={showErr('tlsCert')}><input id="sys-tlscert" class="input mono" bind:value={form.tlsCert} disabled={!i.can_manage} /></Field>
                <Field id="sys-tlskey" label="TLS key" error={showErr('tlsKey')}><input id="sys-tlskey" class="input mono" bind:value={form.tlsKey} disabled={!i.can_manage} /></Field>
              </div>
              <p class="text-xs text-muted">TLS files (absolute paths on the server) go with a <span class="mono">tcp://</span> endpoint.</p>
            {:else}
              <p class="text-muted">{form.kind === 'consul' ? 'Consul' : 'Nomad'} services with route tags are discovered through its HTTP API.</p>
              <Field id="sys-url" label="Address" error={showErr('url')} hint="http://host:port or https://host:port, without a path or credentials.">
                <input id="sys-url" class="input mono" bind:value={form.url} placeholder={form.kind === 'consul' ? 'http://127.0.0.1:8500' : 'http://127.0.0.1:4646'} disabled={!i.can_manage} />
              </Field>
              <Field id="sys-token" label="Token file (optional)" error={showErr('tokenFile')} hint="A file on the server that holds the ACL token (never the token itself).">
                <input id="sys-token" class="input mono" bind:value={form.tokenFile} disabled={!i.can_manage} />
              </Field>
              <Field id="sys-cadir" label="CA bundle" error={showErr('catalogCa')} hint="Absolute path. An https:// address needs it; an http:// one has none.">
                <input id="sys-cadir" class="input mono" bind:value={form.catalogCa} disabled={!i.can_manage} />
              </Field>
            {/if}

            <ErrorBanner message={formError} />
            {#if i.can_manage}<div><button class="btn btn-primary" disabled={busy || !canAct(i)}>Save route sources</button></div>{/if}
          </form>
        </Panel>

        <Panel title="Gateway" description="Restart it to apply settings it reads only at start.">
          <div class="flex flex-wrap items-center gap-3">
            {#if i.can_manage}<button class="btn btn-danger" onclick={restart} disabled={busy || !canAct(i)}>Restart gateway</button>{/if}
            {#if i.status}<StatusBadge tone={statusTone(i.status)} text={i.status.state === 'running' ? `${actionLabel(i.status.action)} running` : `${actionLabel(i.status.action)} ${i.status.ok ? 'done' : 'failed'}`} />{/if}
          </div>
        </Panel>
      {/if}
    {/snippet}
  </PanelState>
</div>
