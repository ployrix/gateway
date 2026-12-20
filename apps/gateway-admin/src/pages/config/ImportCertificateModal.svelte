<script lang="ts">
  import Field from '../../components/Field.svelte';
  import Modal from '../../components/Modal.svelte';
  import { api, errorMessage } from '../../lib/api';
  import { importRequest, type ImportPlan } from '../../lib/certificates';
  import { toast } from '../../lib/dialogs.svelte';
  import { opSign } from '../../lib/domains';
  import type { ConfigDraft } from '../../lib/draft.svelte';

  // Import a PEM certificate and key: the gateway checks the pair and stores it owner-only,
  // the server answers a plan (a `certificates` entry), and Apply sends it with its version.
  // Mounted only while open (CertificatesTab), so each opening starts empty.
  let { open = $bindable(false), draft, ondone }: { open: boolean; draft: ConfigDraft; ondone: () => void } = $props();

  let name = $state('');
  let certPem = $state('');
  let keyPem = $state('');
  let hosts = $state('');
  let isDefault = $state(false);
  let plan = $state.raw<ImportPlan | null>(null);
  let problem = $state('');
  let busy = $state(false);

  // The form scrolls inside the dialog: bring each new problem into view, or Check
  // would seem to do nothing.
  function reveal(_text: string) {
    return (el: HTMLElement) => el.scrollIntoView({ block: 'nearest' });
  }

  async function readFile(e: Event, into: 'cert' | 'key') {
    const file = (e.currentTarget as HTMLInputElement).files?.[0];
    if (!file) return;
    if (file.size > 64 * 1024) {
      problem = `${file.name} is larger than 64 KiB.`;
      return;
    }
    const text = await file.text();
    if (into === 'cert') certPem = text;
    else keyPem = text;
  }

  async function preview(e: SubmitEvent) {
    e.preventDefault();
    plan = null;
    const r = importRequest({ name, certPem, keyPem, hosts, isDefault });
    if (typeof r === 'string') {
      problem = r;
      return;
    }
    busy = true;
    problem = '';
    try {
      plan = await api.certificateImport(r);
      // The key now lives only on the gateway; drop the browser's copy.
      keyPem = '';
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
      const r = await api.apply(plan.document as never, plan.version, `import certificate ${name.trim()}`);
      await draft.load();
      ondone();
      open = false;
      toast(`Certificate ${name.trim()} served from version ${r.version}.`);
    } catch (err) {
      problem = errorMessage(err);
      plan = null;
    } finally {
      busy = false;
    }
  }
</script>

<Modal bind:open dirty={!!plan || !!keyPem} title="Import a certificate" description="The gateway checks that the key matches and the certificate is valid now, and keeps both owner-only. Nothing is served until you apply.">
  {#if draft.dirty}
    <p class="text-sm text-warn" role="alert">The configuration has unapplied edits. Apply or discard them first: the certificate is added to the running version.</p>
  {:else}
    <form class="flex flex-col gap-3.5" onsubmit={preview} novalidate>
      <Field id="imp-name" label="Name" hint="Lower-case letters, digits, '-', '_' and '.'. An existing certificate of this name gets the new files."><input id="imp-name" class="input mono" bind:value={name} autocomplete="off" spellcheck="false" autocapitalize="off" /></Field>
      <Field id="imp-cert" label="Certificate (PEM chain)" hint="Paste it, or choose the file.">
        <textarea id="imp-cert" class="input mono h-24 text-xs" bind:value={certPem} spellcheck="false" autocapitalize="off"></textarea>
      </Field>
      <input type="file" accept=".pem,.crt,.cer" aria-label="Certificate file" class="text-xs" onchange={(e) => readFile(e, 'cert')} />
      <Field id="imp-key" label="Private key (PEM)" hint="Sent once to the gateway over this session; it is never shown again.">
        <textarea id="imp-key" class="input mono h-20 text-xs" bind:value={keyPem} spellcheck="false" autocapitalize="off" autocomplete="off"></textarea>
      </Field>
      <input type="file" accept=".pem,.key" aria-label="Key file" class="text-xs" onchange={(e) => readFile(e, 'key')} />
      <Field id="imp-hosts" label="Hosts" hint="Empty: every name in the certificate. Otherwise some of them, separated by commas or lines."><textarea id="imp-hosts" class="input mono h-14" bind:value={hosts} spellcheck="false" autocapitalize="off"></textarea></Field>
      <label class="flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={isDefault} /> Default certificate (unknown names, clients without SNI)</label>
      {#if problem}<p class="text-sm text-bad" role="alert" {@attach reveal(problem)}>{problem}</p>{/if}
      {#if plan?.valid}
        <div class="rounded-[10px] border border-line bg-sunken p-3 text-sm" aria-label="Plan">
          <p class="mb-1 mono text-xs">{plan.certificate.names.join(', ')} · {plan.certificate.issuer}</p>
          <ul class="mb-2 list-disc pl-5">{#each plan.notes as n, i (i)}<li>{n}</li>{/each}</ul>
          <ul class="mono text-xs text-muted">{#each plan.changes.slice(0, 50) as c, i (i)}<li>{opSign[c.op] ?? '~'} {c.path}</li>{/each}</ul>
        </div>
      {/if}
      <div class="flex justify-end gap-2">
        <button type="button" class="btn" onclick={() => (open = false)}>Cancel</button>
        <button type="submit" class="btn" disabled={busy || !!plan}>Check</button>
        <button type="button" class="btn btn-primary" disabled={busy || !plan?.valid} onclick={apply}>Apply</button>
      </div>
    </form>
  {/if}
</Modal>
