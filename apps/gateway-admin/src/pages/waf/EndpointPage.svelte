<script lang="ts">
  import { untrack } from 'svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Field from '../../components/Field.svelte';
  import Icon from '../../components/Icon.svelte';
  import PageHeader from '../../components/PageHeader.svelte';
  import PageState from '../../components/PageState.svelte';
  import Panel from '../../components/Panel.svelte';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import {
    DEFAULT_HEALTH_PORT, DEFAULT_INTERVAL_MS, DEFAULT_SITE_HEADER, endpointServerErrors, endpointToForm, formToEndpoint, hasProblems, problemsText, validateEndpoint,
    type EndpointForm,
  } from '../../lib/waf';
  import type { WafStore } from '../../lib/waf.svelte';
  import WafBanners from './WafBanners.svelte';

  // Where the WAF is and how the gateway reaches it. Owners and administrators only (App and
  // the sidebar hide the page from other roles).
  let { store }: { store: WafStore } = $props();
  const uid = $props.id();
  const status = $derived(store.status.data);
  let f = $state<EndpointForm>(endpointToForm(null));
  let loadedFor = $state<number | null | undefined>(undefined);
  let tried = $state(false);
  let server = $state<Record<string, string>>({});
  let formError = $state('');
  let busy = $state(false);

  // The form is filled from the configuration once per version read (not while editing).
  $effect(() => {
    const s = status;
    if (!s) return;
    untrack(() => {
      if (loadedFor === s.version) return;
      loadedFor = s.version;
      f = endpointToForm(s.endpoint);
      server = {};
      formError = '';
    });
  });

  const errors = $derived(validateEndpoint(f));
  const shown = $derived<Record<string, string>>({ ...(tried ? errors : {}), ...server });
  const err = (k: string) => shown[k] ?? '';
  const stored = $derived(JSON.stringify(endpointToForm(status?.endpoint)));
  const dirty = $derived(JSON.stringify(f) !== stored);
  const clear = (k: string) => {
    if (server[k]) {
      const { [k]: _gone, ...rest } = server;
      server = rest;
    }
  };

  async function save(e: SubmitEvent) {
    e.preventDefault();
    tried = true;
    server = {};
    formError = '';
    if (hasProblems(errors)) return;
    busy = true;
    const r = await store.saveEndpoint(formToEndpoint(f));
    busy = false;
    if (r.ok) {
      loadedFor = undefined;
      tried = false;
      toast(`WAF endpoint saved as configuration version ${r.value}.`);
    } else if (r.failure.kind === 'invalid') {
      const { errors: fe, rest } = endpointServerErrors(r.failure.message);
      server = fe;
      formError = rest.length ? `The gateway refused the configuration: ${problemsText(rest)}` : hasProblems(fe) ? '' : r.failure.message;
    } else if (r.failure.kind === 'error') formError = r.failure.message;
  }
  async function remove() {
    if (!(await confirmAction({ title: 'Remove the WAF endpoint?', message: 'Without an address the WAF cannot be reached. The gateway refuses a configuration where a route still has an active policy, so switch those routes to Off or remove their policies first.', confirmLabel: 'Remove endpoint', danger: true }))) return;
    busy = true;
    formError = '';
    const r = await store.saveEndpoint(null);
    busy = false;
    if (r.ok) {
      loadedFor = undefined;
      toast('WAF endpoint removed.');
    } else if (r.failure.kind === 'invalid' || r.failure.kind === 'error') formError = r.failure.message;
  }
  function reset() {
    f = endpointToForm(status?.endpoint);
    tried = false;
    server = {};
    formError = '';
  }
</script>

<PageHeader title="WAF endpoint" crumbs={[{ label: 'Web application firewall', href: '#/security/waf/overview' }]}
  description="Where the WAF container listens and how the gateway checks it. Protected routes go through this address on their way to the application." />

{#if store.status.kind === 'loading'}
  <PageState kind="loading" />
{:else if !status}
  <PageState kind={store.status.kind === 'denied' || store.status.kind === 'notfound' ? store.status.kind : 'error'} message={store.status.message} onretry={() => void store.reload(false)} />
{:else}
  <div class="flex flex-col gap-4">
    <WafBanners {store} />
    <Panel title="Endpoint" description={status.endpoint ? 'Saved as a new configuration version right away.' : 'Not set: policies stay inactive until the WAF has an address.'}>
      <form class="flex max-w-2xl flex-col gap-4" onsubmit={save} novalidate>
        <Field id="{uid}-addr" label="Address" error={err('address')} hint="The WAF's sites listener as host:port: a container name on the gateway's network or an IPv4 address. Not a Unix socket.">
          <input id="{uid}-addr" class="input mono" bind:value={f.address} oninput={() => clear('address')} placeholder="ployrix-waf:8080" autocomplete="off" spellcheck="false" aria-invalid={!!shown.address} />
        </Field>
        <div class="grid gap-3.5 sm:grid-cols-2">
          <Field id="{uid}-hp" label="Health port" error={err('health_port')} hint="Port of the WAF's health listener on the same address (default {DEFAULT_HEALTH_PORT}).">
            <input id="{uid}-hp" class="input mono" inputmode="numeric" bind:value={f.health_port} oninput={() => clear('health_port')} autocomplete="off" aria-invalid={!!shown.health_port} />
          </Field>
          <Field id="{uid}-int" label="Check interval (ms)" error={err('check_interval_ms')} hint="How often the gateway checks health (default {DEFAULT_INTERVAL_MS.toLocaleString('en-US')}). The WAF counts as down after three failed checks in a row and up again after two passing ones.">
            <input id="{uid}-int" class="input mono" inputmode="numeric" bind:value={f.check_interval_ms} oninput={() => clear('check_interval_ms')} autocomplete="off" aria-invalid={!!shown.check_interval_ms} />
          </Field>
        </div>
        <Field id="{uid}-fail" label="Default when the WAF is down" error={err('fail_mode')} hint={f.fail_mode === 'closed' ? 'Fail closed: while the WAF is down, blocking routes answer 503. Nothing reaches the application uninspected.' : 'Fail open: while the WAF is down, blocking routes send requests straight to the application, uninspected.'}>
          <select id="{uid}-fail" class="input" bind:value={f.fail_mode} onchange={() => clear('fail_mode')}>
            <option value="closed">Fail closed (503, safest)</option>
            <option value="open">Fail open (uninspected)</option>
          </select>
        </Field>
        <p class="-mt-2 text-xs text-muted">A blocking route can override this in its policy. Routes in detect mode always fail open.</p>
        <Field id="{uid}-hdr" label="Site header" error={err('site_header')} hint="The header that names the route to the WAF (default {DEFAULT_SITE_HEADER}). The gateway removes any value a client sends.">
          <input id="{uid}-hdr" class="input mono" bind:value={f.site_header} oninput={() => clear('site_header')} autocomplete="off" spellcheck="false" aria-invalid={!!shown.site_header} />
        </Field>
        <ErrorBanner message={formError} />
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div>{#if status.endpoint}<button type="button" class="btn btn-danger" onclick={remove} disabled={busy}>Remove endpoint</button>{/if}</div>
          <div class="flex gap-2">
            <button type="button" class="btn" onclick={reset} disabled={busy || !dirty}>Reset</button>
            <button type="submit" class="btn btn-primary" disabled={busy || !dirty}>{busy ? 'Saving…' : 'Save endpoint'}</button>
          </div>
        </div>
      </form>
    </Panel>
    {#if status.sync.state === 'unreachable'}
      <p class="flex items-start gap-2 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="status"><Icon name="alert" class="mt-0.5 size-4 shrink-0 text-warn" /><span>The WAF does not answer right now. Check the address and that the container runs; <a class="link" href="#/security/waf/overview">Overview</a> has the last error.</span></p>
    {/if}
  </div>
{/if}
