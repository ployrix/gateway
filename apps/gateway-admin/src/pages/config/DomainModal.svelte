<script lang="ts">
  import { untrack } from 'svelte';
  import Field from '../../components/Field.svelte';
  import Modal from '../../components/Modal.svelte';
  import { api, errorMessage } from '../../lib/api';
  import { toast } from '../../lib/dialogs.svelte';
  import { domainRequest, opSign, statuses, type Canonical, type DomainPlan } from '../../lib/domains';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { list, str } from '../../lib/gwconfig';

  // "Add a domain": the server's wizard engine builds the routes, redirects and certificate;
  // this shows its plan and applies it with the version it was built from.
  // `target`: a new upstream's address chosen elsewhere (a discovered container).
  let { open = $bindable(false), draft, target: chosen = '' }: { open: boolean; draft: ConfigDraft; target?: string } = $props();

  const upstreams = $derived(list(draft.saved ?? {}, 'upstreams').map((u) => str(u, 'id')));
  let domain = $state('');
  let canonical = $state<Canonical>('www');
  let https = $state(true);
  let redirectStatus = $state(308);
  // Mounted only while open (RoutesTab), so each opening starts from these values.
  let upstream = $state(untrack(() => (chosen ? '' : (upstreams[0] ?? ''))));
  let target = $state(untrack(() => chosen));
  let plan = $state.raw<DomainPlan | null>(null);
  let problem = $state('');
  let busy = $state(false);

  async function preview(e: SubmitEvent) {
    e.preventDefault();
    plan = null;
    const r = domainRequest({ domain, canonical, https, redirectStatus, upstream, target });
    if (typeof r === 'string') {
      problem = r;
      return;
    }
    busy = true;
    problem = '';
    try {
      plan = await api.domainPlan(r);
      if (!plan.valid) problem = plan.error ?? 'The result is not a valid configuration.';
    } catch (err) {
      problem = errorMessage(err);
    } finally {
      busy = false;
    }
  }

  async function apply() {
    if (!plan?.valid || busy) return;
    busy = true;
    try {
      const r = await api.apply(plan.document as never, plan.version, `domain ${domain.trim().toLowerCase()}`);
      await draft.load();
      open = false;
      toast(`Domain added as version ${r.version}.`);
    } catch (err) {
      problem = errorMessage(err);
      plan = null;
    } finally {
      busy = false;
    }
  }
</script>

<Modal bind:open dirty={!!plan} title="Add a domain" description="Routes, single-hop www and HTTPS redirects and a certificate, built by the gateway's domain engine. Nothing changes until you apply.">
  {#if draft.dirty}
    <p class="text-sm text-warn" role="alert">The configuration has unapplied edits. Apply or discard them first: a domain is added to the running version.</p>
  {:else}
    <form class="flex flex-col gap-3.5" onsubmit={preview} novalidate>
      <Field id="dom-name" label="Domain" hint="For example example.com; www.example.com works too."><input id="dom-name" class="input mono" bind:value={domain} autocomplete="off" spellcheck="false" autocapitalize="off" /></Field>
      <Field id="dom-canonical" label="Canonical name" hint="The other name redirects to it in one hop.">
        <select id="dom-canonical" class="input" bind:value={canonical}>
          <option value="www">www.{domain.trim() || 'example.com'}</option>
          <option value="apex">{domain.trim().replace(/^www\./, '') || 'example.com'} (without www)</option>
          <option value="none">Only this name</option>
        </select>
      </Field>
      <label class="flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={https} />HTTPS with an automatic certificate; plain HTTP redirects to it</label>
      {#if https}
        <Field id="dom-status" label="Redirect status" hint="For HTTP to HTTPS and the alias. 308 and 301 are permanent, 307 and 302 temporary; 307 and 308 keep the method and body.">
          <select id="dom-status" class="input" bind:value={redirectStatus}>{#each statuses as s (s)}<option value={s}>{s}</option>{/each}</select>
        </Field>
      {/if}
      <Field id="dom-upstream" label="Upstream" hint="Where the requests go.">
        <select id="dom-upstream" class="input mono" bind:value={upstream}>
          <option value="">New upstream (address below)</option>
          {#each upstreams as u (u)}<option value={u}>{u}</option>{/each}
        </select>
      </Field>
      {#if !upstream}
        <Field id="dom-target" label="Address" hint="host:port, for example 10.0.0.5:8080, or https://host:port."><input id="dom-target" class="input mono" bind:value={target} autocomplete="off" spellcheck="false" /></Field>
      {/if}
      {#if problem}<p class="text-sm text-bad" role="alert">{problem}</p>{/if}
      {#if plan?.valid}
        <div class="rounded-[10px] border border-line bg-sunken p-3 text-sm" aria-label="Plan">
          <ul class="mb-2 list-disc pl-5">{#each plan.notes as n, i (i)}<li>{n}</li>{/each}</ul>
          <ul class="mono text-xs text-muted">{#each plan.changes.slice(0, 50) as c, i (i)}<li>{opSign[c.op] ?? '~'} {c.path}</li>{/each}</ul>
          {#if plan.changes.length > 50}<p class="text-xs text-muted">… and {plan.changes.length - 50} more</p>{/if}
        </div>
      {/if}
      <div class="flex justify-end gap-2">
        <button type="button" class="btn" onclick={() => (open = false)}>Cancel</button>
        <button type="submit" class="btn" disabled={busy}>Preview</button>
        <button type="button" class="btn btn-primary" disabled={busy || !plan?.valid} onclick={apply}>Apply</button>
      </div>
    </form>
  {/if}
</Modal>
