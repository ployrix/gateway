<script lang="ts">
  import { untrack } from 'svelte';
  import CheckGroup from '../../components/CheckGroup.svelte';
  import Field from '../../components/Field.svelte';
  import Modal from '../../components/Modal.svelte';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { addSite, commonTenant, list, str, strs } from '../../lib/gwconfig';
  import { toast } from '../../lib/dialogs.svelte';
  import { hasErrors, splitList, validateSite } from '../../lib/validation';

  // "Add a site": domains and where they go, as an upstream and a forward route in one step.
  let { open = $bindable(false), draft }: { open: boolean; draft: ConfigDraft } = $props();

  const doc = $derived(draft.doc ?? {});
  const listeners = $derived(list(doc, 'listeners').filter((l) => str(l, 'protocol') !== 'tcp'));
  const names = $derived(listeners.map((l) => str(l, 'name')));
  const used = $derived(list(doc, 'routes').flatMap((r) => strs(r, 'hosts')));

  let domainsText = $state('');
  let targetsText = $state('');
  let chosen = $state<string[]>([]);
  let tenant = $state('');
  let tried = $state(false);

  /** The form as it was opened, to tell whether there are unsaved edits. */
  let opened = $state('');
  const snapshot = () => JSON.stringify([domainsText, targetsText, chosen, tenant]);
  const dirty = $derived(open && opened !== '' && snapshot() !== opened);

  const form = $derived({ domains: splitList(domainsText), targets: splitList(targetsText), listeners: chosen, tenant });
  const errors = $derived(validateSite(form, { listeners: names, usedHosts: used }));
  const shown = $derived(tried ? errors : {});

  $effect(() => {
    if (!open) return;
    domainsText = '';
    targetsText = '';
    tenant = commonTenant(doc);
    // The http listeners: the site answers there, and a redirect route can send it on to https.
    const http = listeners.filter((l) => str(l, 'protocol') === 'http').map((l) => str(l, 'name'));
    chosen = http.length ? http : names.slice(0, 1);
    tried = false;
    opened = untrack(snapshot);
  });

  function submit(e: SubmitEvent) {
    e.preventDefault();
    tried = true;
    if (hasErrors(errors)) return;
    const r = addSite(doc, form);
    draft.setDoc(r.doc);
    open = false;
    toast(`Added upstream and route "${r.routeId}" to the draft.`);
  }
</script>

<Modal bind:open {dirty} title="Add a site" description="Creates an upstream with these addresses and a route that forwards the domains to it.">
  <form class="flex flex-col gap-3.5" onsubmit={submit} novalidate>
    <Field id="site-domains" label="Domains" error={shown.domains} hint="One per line, for example shop.example.com."><textarea id="site-domains" class="input mono h-20" bind:value={domainsText} spellcheck="false" autocapitalize="off" aria-invalid={!!shown.domains}></textarea></Field>
    <Field id="site-targets" label="Where it runs" error={shown.targets} hint="One address per line: 10.0.0.5:8080 or app:3000. Several addresses share the traffic."><textarea id="site-targets" class="input mono h-20" bind:value={targetsText} spellcheck="false" autocapitalize="off" aria-invalid={!!shown.targets}></textarea></Field>
    <CheckGroup legend="Listeners" options={names} bind:selected={chosen} error={shown.listeners} empty="Add a listener first (Listeners tab)." />
    <Field id="site-tenant" label="Tenant" error={shown.tenant} hint="Owner of the new upstream and route."><input id="site-tenant" class="input mono" bind:value={tenant} autocomplete="off" aria-invalid={!!shown.tenant} /></Field>
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (open = false)}>Cancel</button>
      <button type="submit" class="btn btn-primary">Add to draft</button>
    </div>
  </form>
</Modal>
