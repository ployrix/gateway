<script lang="ts">
  import { untrack } from 'svelte';
  import Field from '../components/Field.svelte';
  import Modal from '../components/Modal.svelte';
  import { api, errorMessage } from '../lib/api';
  import { copyText } from '../lib/clipboard';
  import type { BuiltLabels, LabelCache, LabelTls, SeenContainer } from '../lib/containers';
  import { toast } from '../lib/dialogs.svelte';
  import { splitList } from '../lib/validation';

  // Labels for a container, written by the server's label builder. Text only: the container
  // keeps running unchanged until the operator recreates it with these labels.
  let { open = $bindable(false), container }: { open: boolean; container: SeenContainer } = $props();

  let hosts = $state('');
  let port = $state(untrack(() => (container.ports.length === 1 ? '' : String(container.ports[0] ?? ''))));
  let path = $state('');
  let stripPath = $state(false);
  let tls = $state<LabelTls>('auto');
  const networks = $derived(Object.keys(container.networks));
  let network = $state(untrack(() => (Object.keys(container.networks).length > 1 ? Object.keys(container.networks)[0] : '')));
  let compress = $state(true);
  let cache = $state<LabelCache>('none');
  let built = $state.raw<BuiltLabels | null>(null);
  let problem = $state('');
  let busy = $state(false);
  let asked = 0;

  // The labels to copy are those of the fields as they are: a change takes the shown ones away,
  // and those still on their way are dropped.
  function changed() {
    asked++;
    built = null;
    problem = '';
    busy = false;
  }

  async function build(e: SubmitEvent) {
    e.preventDefault();
    changed();
    const p = port.trim();
    if (p && !/^\d{1,5}$/.test(p)) {
      problem = 'The port is a number from 1 to 65535.';
      return;
    }
    const my = asked;
    busy = true;
    try {
      const labels = await api.containerLabels({
        hosts: splitList(hosts),
        port: p ? Number(p) : undefined,
        path: path.trim() || undefined,
        strip_path: stripPath,
        tls,
        network: network || undefined,
        compress,
        cache,
      });
      if (my === asked) built = labels;
    } catch (err) {
      if (my === asked) problem = errorMessage(err);
    } finally {
      if (my === asked) busy = false;
    }
  }

  async function copy(text: string) {
    toast((await copyText(text)) ? 'Copied.' : 'Could not copy; select the text instead.');
  }
</script>

<Modal bind:open title="Labels for {container.name}" description="The gateway routes a container that carries these labels. Nothing changes here: add them to the service and recreate it (docker compose up -d) when you choose.">
  <form class="flex flex-col gap-3.5" onsubmit={build} oninput={changed} novalidate>
    <Field id="lab-hosts" label="Host names" hint="Separated by commas, for example shop.example.com, www.shop.example.com."><input id="lab-hosts" class="input mono" bind:value={hosts} autocomplete="off" spellcheck="false" autocapitalize="off" /></Field>
    <Field id="lab-port" label="Port" hint={container.ports.length === 1 ? `Optional: the container exposes only ${container.ports[0]}.` : 'The container port that serves HTTP.'}><input id="lab-port" class="input mono" bind:value={port} inputmode="numeric" autocomplete="off" /></Field>
    <Field id="lab-path" label="Path prefix (optional)" hint="Only requests under it, for example /api."><input id="lab-path" class="input mono" bind:value={path} autocomplete="off" spellcheck="false" /></Field>
    {#if path.trim() && path.trim() !== '/'}<label class="flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={stripPath} />Remove the prefix before the request reaches the container</label>{/if}
    <Field id="lab-tls" label="TLS" hint="Automatic: HTTPS with an ACME certificate for public names, plain HTTP otherwise.">
      <select id="lab-tls" class="input" bind:value={tls}>
        <option value="auto">Automatic</option><option value="acme">ACME certificate</option><option value="file">Certificate from the configuration</option><option value="off">Plain HTTP</option>
      </select>
    </Field>
    {#if networks.length > 1}
      <Field id="lab-net" label="Network" hint="The container has several; the gateway uses its address on this one.">
        <select id="lab-net" class="input mono" bind:value={network}>{#each networks as n (n)}<option value={n}>{n}</option>{/each}</select>
      </Field>
    {/if}
    <label class="flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={compress} />Compress responses</label>
    <Field id="lab-cache" label="Browser cache">
      <select id="lab-cache" class="input" bind:value={cache}><option value="none">Unchanged</option><option value="static">Static assets</option><option value="wordpress">WordPress</option></select>
    </Field>
    {#if problem}<p class="text-sm text-bad" role="alert">{problem}</p>{/if}
    {#if built}
      <div class="flex flex-col gap-2" aria-label="Labels">
        <div class="flex items-center justify-between"><span class="text-sm font-medium">Compose</span><button type="button" class="btn btn-sm" onclick={() => void copy(built?.compose ?? '')}>Copy</button></div>
        <pre class="mono overflow-x-auto rounded-[10px] border border-line bg-sunken p-3 text-xs">{built.compose}</pre>
        <div class="flex items-center justify-between"><span class="text-sm font-medium">docker run</span><button type="button" class="btn btn-sm" onclick={() => void copy(built?.docker_run ?? '')}>Copy</button></div>
        <pre class="mono overflow-x-auto rounded-[10px] border border-line bg-sunken p-3 text-xs">{built.docker_run}</pre>
      </div>
    {/if}
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (open = false)}>Close</button>
      <button type="submit" class="btn btn-primary" disabled={busy}>Write labels</button>
    </div>
  </form>
</Modal>
