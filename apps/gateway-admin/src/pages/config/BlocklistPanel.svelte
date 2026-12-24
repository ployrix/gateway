<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import Field from '../../components/Field.svelte';
  import Panel from '../../components/Panel.svelte';
  import { api } from '../../lib/api';
  import { blocklistToForm, formToBlocklist, sourceLine, sourceName, SPAMHAUS, validateBlocklist, type BlocklistStatus } from '../../lib/blocklist';
  import type { Item } from '../../lib/gwconfig';
  import { Loader } from '../../lib/loader.svelte';
  import { hasErrors } from '../../lib/validation';

  // Clients no route answers. Saves into the draft; the state of the lists comes from the running gateway.
  let { section, asnDatabase, canWrite, owner, onsave }: { section: Item | null; asnDatabase: boolean; canWrite: boolean; owner: boolean; onsave: (v: Item | undefined) => void } = $props();

  let f = $state(untrack(() => blocklistToForm(section)));
  // Starts over when the section changes (a save, a discard, a JSON edit).
  $effect(() => {
    void JSON.stringify(section);
    untrack(() => (f = blocklistToForm(section)));
  });
  const next = $derived(formToBlocklist(section, f));
  const dirty = $derived(JSON.stringify(f) !== JSON.stringify(blocklistToForm(section)));
  const errors = $derived(validateBlocklist(f, { asnDatabase }));
  const e = $derived(dirty ? errors : {});

  const status = new Loader<BlocklistStatus>(() => api.blocklistStatus());
  onMount(() => {
    void status.run();
    const t = setInterval(() => void status.run(true), 10_000);
    return () => clearInterval(t);
  });
  const running = $derived(status.data?.sources ?? []);
</script>

<Panel title="Blocked visitors" description="Visitors every site refuses with 403, before anything else is done for them. TCP routes close the connection.">
  <form class="flex flex-col gap-4" onsubmit={(ev) => { ev.preventDefault(); if (!hasErrors(errors)) onsave(next); }} novalidate>
    <fieldset class="m-0 flex min-w-0 flex-col gap-4 border-0 p-0" disabled={!canWrite}>
      <div class="flex flex-col gap-1">
        <label class="flex items-center gap-2 font-medium"><input type="checkbox" bind:checked={f.spamhaus} /> Block known criminal networks (Spamhaus DROP)</label>
        <p class="text-xs text-muted">Networks hijacked or run by spam and malware operations. The gateway downloads the list from spamhaus.org once a day; no visitor data is sent. Free of charge, under <a class="link" href="https://www.spamhaus.org/blocklists/do-not-route-or-peer/" target="_blank" rel="noopener noreferrer">The Spamhaus Project&rsquo;s terms</a>.</p>
      </div>
      <Field id="bl-addresses" label="Addresses" error={e.addresses} hint="Your own list: one address or CIDR range per line.">
        <textarea id="bl-addresses" class="input mono h-20" bind:value={f.addresses} spellcheck="false" autocapitalize="off" aria-invalid={!!e.addresses} placeholder="203.0.113.0/24"></textarea>
      </Field>
      <Field id="bl-asns" label="Network operators" error={e.asns} hint="AS numbers, one per line: every address of a provider or hosting company. Uses the network database below.">
        <textarea id="bl-asns" class="input mono h-20" bind:value={f.asns} spellcheck="false" autocapitalize="off" aria-invalid={!!e.asns} placeholder="AS64496"></textarea>
      </Field>
      <Field id="bl-except" label="Never block" error={e.except} hint="Addresses let through whatever the lists say. Private addresses are never blocked by a downloaded list.">
        <textarea id="bl-except" class="input mono h-20" bind:value={f.except} spellcheck="false" autocapitalize="off" aria-invalid={!!e.except}></textarea>
      </Field>
      <Field id="bl-sources" label="Other lists" error={e.sources} hint={owner ? 'One per line: an https:// address (fetched once a day) or the absolute path of a file on the gateway\u2019s host (read again when it changes). One address or network a line.' : 'Only owners change these.'}>
        <textarea id="bl-sources" class="input mono h-20" bind:value={f.sources} spellcheck="false" autocapitalize="off" readonly={!owner} aria-invalid={!!e.sources} placeholder="https://lists.example.com/bad.txt"></textarea>
      </Field>
    </fieldset>
    {#if running.length}
      <ul class="m-0 flex list-none flex-col gap-1 p-0 text-xs" aria-label="Lists in use" aria-live="polite">
        {#each running as s (s.source)}
          <li class="min-w-0">
            <span class="break-all font-medium">{sourceName(s.source)}</span>
            <span class="text-muted">{sourceLine(s)}{#if s.source === SPAMHAUS && s.entries} &copy; The Spamhaus Project SLU.{/if}</span>
            {#if s.error}<span class="field-error mt-0 block" role="alert">Last try failed: {s.error}</span>{/if}
          </li>
        {/each}
      </ul>
    {/if}
    {#if canWrite}
      <div class="flex justify-end gap-2">
        <button type="button" class="btn" onclick={() => (f = blocklistToForm(section))} disabled={!dirty}>Reset</button>
        <button type="submit" class="btn btn-primary" disabled={!dirty || hasErrors(errors)}>Save to draft</button>
      </div>
    {/if}
  </form>
</Panel>
