<script lang="ts">
  import { onDestroy, tick } from 'svelte';
  import Field from '../../components/Field.svelte';
  import Modal from '../../components/Modal.svelte';
  import { api } from '../../lib/api';
  import { toast } from '../../lib/dialogs.svelte';
  import { domainRequest, hasPages, opSign, siteUpstreams, statuses, type Canonical, type Keep, type Place, type PlannedDomain } from '../../lib/domains';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { isObject } from '../../lib/gwconfig';
  import { Preview } from '../../lib/preview.svelte';
  import { session } from '../../lib/session.svelte';
  import AgreeToTerms from './AgreeToTerms.svelte';
  import DomainReady from './DomainReady.svelte';

  // "Add a domain": the server's wizard engine builds the routes, redirects and certificate;
  // this shows its plan, applies it with the version it was built from and follows the certificate.
  let { open = $bindable(false), draft }: { open: boolean; draft: ConfigDraft } = $props();

  const upstreams = $derived(siteUpstreams(draft.saved));
  /** The first certificate: whoever adds it agrees to the issuer's terms. */
  const first = $derived(draft.saved !== null && !isObject(draft.saved.acme));
  // Only owners may turn automatic certificates on or send traffic to this machine (the server checks both).
  const owner = $derived(session.me?.user.role === 'owner');
  const where = $derived(
    owner
      ? "10.0.0.5:8080, app:3000, or only the port (3000) for the gateway's own machine; several, separated by commas, share the traffic. Or a folder with the site's files: /srv/www."
      : "10.0.0.5:8080 or app:3000; several, separated by commas, share the traffic. Or a folder with the site's files: /srv/www. Only an owner can name the gateway's own machine, or a folder outside /srv and /var/www.",
  );

  // Mounted only while open (RoutesTab), so each opening starts from these values.
  let domain = $state('');
  /** Where it leads: 'new' an address, 'website' another website, or `at/` and an upstream's id. */
  let leads = $state('new');
  let target = $state('');
  let website = $state('');
  let keep = $state<Keep>('path');
  let https = $state(true);
  let agreed = $state(false);
  let canonical = $state<Canonical>('auto');
  let redirectStatus = $state(308);
  let email = $state('');
  let staging = $state(false);

  const preview = new Preview<PlannedDomain>(onDestroy);
  const plan = $derived(preview.plan);
  let applied = $state.raw<PlannedDomain | null>(null);
  let again = $state<HTMLButtonElement>();

  function place(): Place {
    if (leads === 'new') return { target };
    if (leads === 'website') return { website, keep };
    return { upstream: leads.slice('at/'.length) };
  }

  /** What the button brought up is seen without scrolling. */
  const reveal = (el: HTMLElement) => el.scrollIntoView({ block: 'nearest' });

  function ask(e: SubmitEvent) {
    e.preventDefault();
    const r = domainRequest({ domain, canonical, https, redirectStatus, place: place(), acme: first ? { agreed, email, staging } : undefined });
    void preview.ask(typeof r === 'string' ? r : async () => ({ ...(await api.domainPlan(r)), request: r }));
  }

  async function apply() {
    if (!plan) return;
    const planned = plan;
    const name = planned.names[0] ?? domain.trim();
    await preview.apply(`domain ${name}`, draft, (version) => {
      if (preview.left) toast(`Domain ${name} added in version ${version}.`);
      else applied = planned;
    });
    // A refusal takes the pressed button away with the plan: the keyboard goes on at the one that asks again.
    await tick();
    if (document.activeElement === document.body) again?.focus();
  }
</script>

<Modal bind:open dirty={!applied && preview.touched} dismissable={!preview.applying} title={applied ? 'Domain added' : 'Add a domain'} description={applied ? undefined : 'Sends a domain to an application or another website, with HTTPS. Nothing changes until you apply.'}>
  {#if applied}
    <DomainReady plan={applied} onclose={() => (open = false)} />
  {:else if draft.dirty}
    <p class="text-sm text-warn" role="alert">The configuration has unapplied edits. Apply or discard them first: a domain is added to the running version.</p>
  {:else}
    <form class="flex flex-col gap-3.5" onsubmit={ask} oninput={() => preview.changed()} novalidate>
      <Field id="dom-name" label="Domain" hint="For example example.com or app.example.com."><input id="dom-name" class="input mono" bind:value={domain} autocomplete="off" spellcheck="false" autocapitalize="off" /></Field>
      <Field id="dom-leads" label="Leads to">
        <select id="dom-leads" class="input" bind:value={leads}>
          <option value="new">An application or a folder</option>
          {#each upstreams as u (u)}<option value={`at/${u}`}>Upstream {u}</option>{/each}
          <option value="website">Another website (redirect)</option>
        </select>
      </Field>
      {#if leads === 'new'}
        <Field id="dom-target" label="Where it runs" hint={where}><input id="dom-target" class="input mono" bind:value={target} autocomplete="off" spellcheck="false" autocapitalize="off" /></Field>
      {:else if leads === 'website'}
        <Field id="dom-website" label="Address of the website" hint={hasPages(website) ? 'For example example.com, or the full address of one page.' : 'Every page of the domain leads to this one page.'}><input id="dom-website" class="input mono" bind:value={website} autocomplete="off" spellcheck="false" autocapitalize="off" /></Field>
        {#if hasPages(website)}
          <Field id="dom-keep" label="Its pages">
            <select id="dom-keep" class="input" bind:value={keep}>
              <option value="path">Each leads to the same page there</option>
              <option value="none">All lead to its first page</option>
              <option value="query">All lead to its first page, with what follows a ?</option>
            </select>
          </Field>
        {/if}
      {/if}
      <div class="flex flex-col gap-2 text-sm">
        <label class="flex items-center gap-2"><input type="checkbox" bind:checked={https} />HTTPS with an automatic certificate</label>
        {#if https && first}
          {#if owner}<AgreeToTerms bind:agreed />{:else}<p class="text-muted">Automatic certificates are off, and only an owner can turn them on. Until then HTTPS works only for names that have a certificate.</p>{/if}
        {/if}
      </div>
      <details class="text-sm">
        <summary class="cursor-pointer text-muted hover:text-fg">More options</summary>
        <div class="mt-3 flex flex-col gap-3.5">
          <Field id="dom-canonical" label="Name it is served at" hint="Other names lead to it with one redirect.">
            <select id="dom-canonical" class="input" bind:value={canonical}>
              <option value="auto">As typed; www. leads to it</option>
              <option value="www">With www.</option>
              <option value="apex">Without www.</option>
              <option value="none">Only this name</option>
            </select>
          </Field>
          <Field id="dom-status" label="Redirect status" hint="301 and 308 are permanent, 302 and 307 temporary. 307 and 308 keep the method and body.">
            <select id="dom-status" class="input" bind:value={redirectStatus}>{#each statuses as s (s)}<option value={s}>{s}</option>{/each}</select>
          </Field>
          {#if https && first && owner}
            <Field id="dom-email" label="Email for Let's Encrypt" hint="May stay empty."><input id="dom-email" class="input" type="email" bind:value={email} autocomplete="email" /></Field>
            <label class="flex items-center gap-2"><input type="checkbox" bind:checked={staging} />Test certificates, which browsers do not trust</label>
          {/if}
        </div>
      </details>
      <div class="contents" role="status">
        {#if plan}
          <div class="scroll-mb-16 rounded-[10px] border border-line bg-sunken p-3 text-sm" {@attach reveal}>
            <p class="font-medium">After you apply</p>
            <ul class="mt-1 list-disc pl-5 [overflow-wrap:anywhere]">{#each plan.notes as n, i (i)}<li>{n}</li>{/each}</ul>
            {#if plan.warnings.length}<ul class="mt-2 list-disc pl-5 text-warn [overflow-wrap:anywhere]">{#each plan.warnings as w, i (i)}<li>{w}</li>{/each}</ul>{/if}
            <details class="mt-2">
              <summary class="cursor-pointer text-muted hover:text-fg">Changes in the configuration ({plan.changes.length})</summary>
              <ul class="mono mt-1 text-xs text-muted [overflow-wrap:anywhere]">{#each plan.changes.slice(0, 50) as c, i (i)}<li>{opSign[c.op] ?? '~'} {c.path}</li>{/each}</ul>
              {#if plan.changes.length > 50}<p class="text-xs text-muted">… and {plan.changes.length - 50} more</p>{/if}
            </details>
          </div>
        {/if}
      </div>
      {#if preview.problem}<p class="scroll-mb-16 text-sm text-bad" role="alert" {@attach reveal}>{preview.problem}</p>{/if}
      <div class="flex justify-end gap-2">
        <button type="button" class="btn" disabled={preview.applying} onclick={() => (open = false)}>Cancel</button>
        <button type="submit" class={['btn', !plan && 'btn-primary']} bind:this={again} aria-disabled={preview.busy}>{preview.busy && !plan ? 'Checking…' : 'Preview'}</button>
        {#if plan}<button type="button" class="btn btn-primary" aria-disabled={preview.busy} onclick={apply}>{preview.busy ? 'Applying…' : 'Apply'}</button>{/if}
      </div>
    </form>
  {/if}
</Modal>
