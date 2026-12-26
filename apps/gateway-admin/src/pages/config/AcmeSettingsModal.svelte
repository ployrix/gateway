<script lang="ts">
  import { untrack } from 'svelte';
  import Field from '../../components/Field.svelte';
  import Modal from '../../components/Modal.svelte';
  import { acmeToForm, DIRECTORIES, DNS_PROVIDERS, formToAcme, validateAcme, type AcmeForm, type PropForm } from '../../lib/acme';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { isObject, type Item } from '../../lib/gwconfig';
  import { hasErrors } from '../../lib/validation';

  // Automatic certificates: the CA, the account, and how DNS-01 records get published. DNS
  // credentials are file paths on the gateway's host; no secret is typed here.
  let { open = $bindable(false), draft }: { open: boolean; draft: ConfigDraft } = $props();

  const doc = $derived(draft.doc ?? {});
  const current = $derived<Item | null>(isObject(doc.acme) ? doc.acme : null);
  let f = $state<AcmeForm>(acmeToForm(null));
  let tried = $state(false);
  /** The form as it was opened, to tell whether there are unsaved edits. */
  let opened = $state('');
  const snapshot = () => JSON.stringify(f);
  const dirty = $derived(open && opened !== '' && snapshot() !== opened);

  $effect(() => {
    if (!open) return;
    untrack(() => {
      f = acmeToForm(current);
      tried = false;
      opened = snapshot();
    });
  });

  const errors = $derived(validateAcme(f));
  const shown = $derived(tried ? errors : {});
  const kind = $derived(f.provider.kind);
  const provider = $derived(DNS_PROVIDERS.find((p) => p.value === kind));

  function save(e: SubmitEvent) {
    e.preventDefault();
    tried = true;
    if (hasErrors(errors)) return;
    draft.setDoc({ ...doc, acme: formToAcme(current, f) });
    open = false;
  }
</script>

{#snippet prop(c: PropForm, id: string)}
  <label class="flex items-center gap-2"><input type="checkbox" bind:checked={c.enabled} /> Look the records up before asking the CA to validate (instead of a fixed wait)</label>
  {#if c.enabled}
    <div class="grid gap-3.5 sm:grid-cols-2">
      <Field id="{id}-res" label="Resolvers" error={shown.resolvers} hint="ip:port, one per line. Empty: the system's nameservers."><textarea id="{id}-res" class="input mono h-16" bind:value={c.resolvers} spellcheck="false" autocapitalize="off"></textarea></Field>
      <Field id="{id}-ns" label="Nameservers" error={shown.nameservers} hint="ip:port. Empty: the zone's own nameservers."><textarea id="{id}-ns" class="input mono h-16" bind:value={c.nameservers} spellcheck="false" autocapitalize="off"></textarea></Field>
      <Field id="{id}-port" label="Nameserver port" error={shown.port} hint="Empty: 53."><input id="{id}-port" class="input mono" inputmode="numeric" bind:value={c.port} autocomplete="off" /></Field>
    </div>
  {/if}
{/snippet}

<Modal bind:open {dirty} size="lg" title={current ? 'Edit ACME settings' : 'Turn on automatic certificates'} description="Changes go to the draft. Nothing reaches the gateway until you apply.">
  <form class="flex flex-col gap-4" onsubmit={save} novalidate>
    <Field id="ac-dir" label="Certificate authority">
      <select id="ac-dir" class="input" bind:value={f.directory_choice}>
        {#each DIRECTORIES as d (d.id)}<option value={d.id}>{d.label}</option>{/each}
      </select>
    </Field>
    {#if f.directory_choice === 'custom'}
      <Field id="ac-url" label="Directory URL" error={shown.directory_url} hint="https://… The CA's ACME directory."><input id="ac-url" class="input mono" bind:value={f.directory_url} autocomplete="off" aria-invalid={!!shown.directory_url} /></Field>
    {/if}
    <div>
      <label class="flex items-center gap-2 font-medium"><input type="checkbox" bind:checked={f.agree} aria-invalid={!!shown.agree} /> I agree to the CA's terms of service</label>
      {#if shown.agree}<p class="field-error" role="alert">{shown.agree}</p>{/if}
    </div>
    <Field id="ac-contacts" label="Contact emails" error={shown.contacts} hint="One per line, up to 4. The CA writes here about expiring certificates. Stored as mailto: addresses."><textarea id="ac-contacts" class="input mono h-16" bind:value={f.contacts} spellcheck="false" autocapitalize="off" aria-invalid={!!shown.contacts}></textarea></Field>
    <div class="grid gap-3.5 sm:grid-cols-2">
      <Field id="ac-storage" label="Storage directory" error={shown.storage_dir} hint="Absolute directory for the account key and issued certificates (owner-only permissions)."><input id="ac-storage" class="input mono" bind:value={f.storage_dir} autocomplete="off" aria-invalid={!!shown.storage_dir} /></Field>
      <Field id="ac-renew" label="Renew before expiry (days)" error={shown.renew} hint="1 to 60. Empty: 30."><input id="ac-renew" class="input mono" inputmode="numeric" bind:value={f.renew_before_days} autocomplete="off" aria-invalid={!!shown.renew} /></Field>
    </div>
    <Field id="ac-ca" label="CA bundle (optional)" error={shown.ca_bundle} hint="PEM file of extra roots trusted for the CA's own HTTPS endpoint (a private CA). Absolute path."><input id="ac-ca" class="input mono" bind:value={f.ca_bundle} autocomplete="off" aria-invalid={!!shown.ca_bundle} /></Field>

    <fieldset class="m-0 flex min-w-0 flex-col gap-3 rounded-lg border border-line p-3">
      <legend class="label px-1">DNS-01 validation (wildcard certificates)</legend>
      <Field id="ac-dns" label="Publish DNS records through">
        <select id="ac-dns" class="input" bind:value={f.dns}>
          <option value="none">Nothing (HTTP-01 only)</option>
          <option value="provider">A DNS provider's API</option>
          <option value="hook">An HTTP hook (httpreq)</option>
        </select>
      </Field>
      {#if f.dns === 'provider'}
        <Field id="ac-prov" label="Provider" hint={provider?.hint}>
          <select id="ac-prov" class="input" bind:value={f.provider.kind}>
            {#each DNS_PROVIDERS as p (p.value)}<option value={p.value}>{p.label}</option>{/each}
          </select>
        </Field>
        <Field id="ac-token" label={kind === 'rfc2136' ? 'TSIG key file' : kind === 'acme_dns' ? 'Registration file' : 'API token file'} error={shown.token_file} hint="Absolute path of a file on the gateway's host that holds the credential. The gateway reads it for every call; type no secret here."><input id="ac-token" class="input mono" bind:value={f.provider.api_token_file} autocomplete="off" aria-invalid={!!shown.token_file} /></Field>
        <div class="grid gap-3.5 sm:grid-cols-2">
          {#if kind === 'rfc2136'}
            <Field id="ac-server" label="Name server" error={shown.server} hint="Takes the updates, over TCP. Port 53 unless you give one."><input id="ac-server" class="input mono" bind:value={f.provider.server} placeholder="ns1.example.com" autocomplete="off" autocapitalize="off" spellcheck="false" aria-invalid={!!shown.server} /></Field>
          {/if}
          {#if kind !== 'acme_dns'}
            <Field id="ac-zone" label="Zone (optional)" error={shown.zone} hint="The domain that holds the records. Empty: {kind === 'rfc2136' ? 'the server is asked.' : 'found through the API.'}"><input id="ac-zone" class="input mono" bind:value={f.provider.zone} autocomplete="off" autocapitalize="off" aria-invalid={!!shown.zone} /></Field>
          {/if}
          {#if kind === 'cloudflare'}
            <Field id="ac-zid" label="Cloudflare zone id (optional)" error={shown.zone_id}><input id="ac-zid" class="input mono" bind:value={f.provider.zone_id} autocomplete="off" aria-invalid={!!shown.zone_id} /></Field>
          {/if}
          {#if kind === 'acme_dns'}
            <Field id="ac-api" label="acme-dns address" error={shown.api_url} hint="https://… The API of your acme-dns server."><input id="ac-api" class="input mono" bind:value={f.provider.api_url} autocomplete="off" autocapitalize="off" spellcheck="false" aria-invalid={!!shown.api_url} /></Field>
          {:else if kind !== 'rfc2136'}
            <Field id="ac-api" label="API URL (optional)" error={shown.api_url} hint="Empty: the provider's public API."><input id="ac-api" class="input mono" bind:value={f.provider.api_url} autocomplete="off" aria-invalid={!!shown.api_url} /></Field>
          {/if}
          <Field id="ac-pps" label="Wait after publishing (s)" error={shown.prop_seconds} hint="Empty: 10."><input id="ac-pps" class="input mono" inputmode="numeric" bind:value={f.provider.propagation_seconds} autocomplete="off" aria-invalid={!!shown.prop_seconds} /></Field>
        </div>
        {@render prop(f.provider_check, 'ac-pc')}
      {:else if f.dns === 'hook'}
        <Field id="ac-hep" label="Hook endpoint" error={shown.endpoint} hint="http:// or https:// base URL without credentials. The gateway POSTs to /present and /cleanup."><input id="ac-hep" class="input mono" bind:value={f.hook.endpoint} autocomplete="off" aria-invalid={!!shown.endpoint} /></Field>
        <div class="grid gap-3.5 sm:grid-cols-2">
          <Field id="ac-hu" label="Username" error={shown.username}><input id="ac-hu" class="input mono" bind:value={f.hook.username} autocomplete="off" aria-invalid={!!shown.username} /></Field>
          <Field id="ac-hpf" label="Password file" error={shown.password_file} hint="Absolute path of a file that holds the password."><input id="ac-hpf" class="input mono" bind:value={f.hook.password_file} autocomplete="off" aria-invalid={!!shown.password_file} /></Field>
          <Field id="ac-hps" label="Wait after publishing (s)" error={shown.prop_seconds} hint="Empty: 10."><input id="ac-hps" class="input mono" inputmode="numeric" bind:value={f.hook.propagation_seconds} autocomplete="off" aria-invalid={!!shown.prop_seconds} /></Field>
        </div>
        {@render prop(f.hook_check, 'ac-hc')}
      {/if}
    </fieldset>
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (open = false)}>Cancel</button>
      <button type="submit" class="btn btn-primary">{current ? 'Save to draft' : 'Turn on (add to draft)'}</button>
    </div>
  </form>
</Modal>
