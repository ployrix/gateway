<script lang="ts">
  import { onDestroy } from 'svelte';
  import Field from '../../components/Field.svelte';
  import Modal from '../../components/Modal.svelte';
  import { api } from '../../lib/api';
  import { importRequest, keyHint, MAX_PEM, type ImportPlan, type ImportRequest } from '../../lib/certificates';
  import { toast } from '../../lib/dialogs.svelte';
  import { opSign } from '../../lib/domains';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { chosenText } from '../../lib/files';
  import { Preview } from '../../lib/preview.svelte';

  // Import a PEM certificate and key: the gateway checks the pair and stores it owner-only,
  // the server answers a plan (a `certificates` entry), and Apply sends it with its version.
  // Mounted only while open (CertificatesTab), so each opening starts empty.
  let { open = $bindable(false), draft, ondone }: { open: boolean; draft: ConfigDraft; ondone: () => void } = $props();

  let name = $state('');
  let certPem = $state('');
  let keyPem = $state('');
  let sent = $state(false);
  let hosts = $state('');
  let isDefault = $state(false);
  const preview = new Preview<ImportPlan>(onDestroy);
  const plan = $derived(preview.plan);

  // The form scrolls inside the dialog: bring each new problem into view, or Check
  // would seem to do nothing.
  function reveal(_text: string) {
    return (el: HTMLElement) => el.scrollIntoView({ block: 'nearest' });
  }

  async function readFile(field: HTMLInputElement, into: 'cert' | 'key') {
    const chosen = await chosenText(field, MAX_PEM);
    if (chosen === null) return;
    preview.changed();
    if (typeof chosen === 'string') void preview.ask(chosen);
    else if (into === 'cert') certPem = chosen.text;
    else keyPem = chosen.text;
  }

  function ask(e: SubmitEvent) {
    e.preventDefault();
    // What was checked is not asked again: the key is gone from here by then.
    if (plan) return;
    const r = importRequest({ name, certPem, keyPem, hosts, isDefault });
    void preview.ask(typeof r === 'string' ? r : () => send(r));
  }

  async function send(r: ImportRequest): Promise<ImportPlan> {
    const key = keyPem;
    const answer = await api.certificateImport(r);
    // The key now lives only on the gateway, whatever the plan is worth; drop the browser's copy.
    if (keyPem === key) {
      keyPem = '';
      sent = true;
    }
    return answer;
  }

  function apply() {
    const served = name.trim();
    void preview.apply(`import certificate ${served}`, draft, (version) => {
      ondone();
      if (!preview.left) open = false;
      toast(`Certificate ${served} served from version ${version}.`);
    });
  }
</script>

<Modal bind:open dirty={preview.touched} dismissable={!preview.applying} title="Import a certificate" description="The gateway checks that the key matches and the certificate is valid now, and keeps both owner-only. Nothing is served until you apply.">
  {#if draft.dirty}
    <p class="text-sm text-warn" role="alert">The configuration has unapplied edits. Apply or discard them first: the certificate is added to the running version.</p>
  {:else}
    <form class="flex flex-col gap-3.5" onsubmit={ask} oninput={() => preview.changed()} novalidate>
      <Field id="imp-name" label="Name" hint="Lower-case letters, digits, '-', '_' and '.'. An existing certificate of this name gets the new files."><input id="imp-name" class="input mono" bind:value={name} autocomplete="off" spellcheck="false" autocapitalize="off" /></Field>
      <Field id="imp-cert" label="Certificate (PEM chain)" hint="Paste it, or choose the file.">
        <textarea id="imp-cert" class="input mono h-24 text-xs" bind:value={certPem} spellcheck="false" autocapitalize="off"></textarea>
      </Field>
      <input type="file" accept=".pem,.crt,.cer" aria-label="Certificate file" class="text-xs" onchange={(e) => readFile(e.currentTarget, 'cert')} />
      <Field id="imp-key" label="Private key (PEM)" hint={keyHint(sent && !keyPem)}>
        <textarea id="imp-key" class="input mono h-20 text-xs" bind:value={keyPem} spellcheck="false" autocapitalize="off" autocomplete="off"></textarea>
      </Field>
      <input type="file" accept=".pem,.key" aria-label="Key file" class="text-xs" onchange={(e) => readFile(e.currentTarget, 'key')} />
      <Field id="imp-hosts" label="Hosts" hint="Empty: every name in the certificate. Otherwise some of them, separated by commas or lines."><textarea id="imp-hosts" class="input mono h-14" bind:value={hosts} spellcheck="false" autocapitalize="off"></textarea></Field>
      <label class="flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={isDefault} /> Default certificate (unknown names, clients without SNI)</label>
      {#if preview.problem}<p class="text-sm text-bad" role="alert" {@attach reveal(preview.problem)}>{preview.problem}</p>{/if}
      {#if plan}
        <div class="rounded-[10px] border border-line bg-sunken p-3 text-sm" aria-label="Plan">
          <p class="mb-1 mono text-xs">{plan.certificate.names.join(', ')} · {plan.certificate.issuer}</p>
          <ul class="mb-2 list-disc pl-5">{#each plan.notes as n, i (i)}<li>{n}</li>{/each}</ul>
          <ul class="mono text-xs text-muted">{#each plan.changes.slice(0, 50) as c, i (i)}<li>{opSign[c.op] ?? '~'} {c.path}</li>{/each}</ul>
        </div>
      {/if}
      <div class="flex justify-end gap-2">
        <button type="button" class="btn" disabled={preview.applying} onclick={() => (open = false)}>Cancel</button>
        <button type="submit" class="btn" aria-disabled={preview.busy || !!plan}>Check</button>
        <button type="button" class="btn btn-primary" aria-disabled={!preview.ready} onclick={apply}>Apply</button>
      </div>
    </form>
  {/if}
</Modal>
