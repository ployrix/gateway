<script lang="ts">
  import ErrorBanner from '../components/ErrorBanner.svelte';
  import Modal from '../components/Modal.svelte';
  import StatusBadge from '../components/StatusBadge.svelte';
  import { api, ApiError, errorMessage } from '../lib/api';
  import { toast } from '../lib/dialogs.svelte';
  import { labels, tone, type Finding, type FixPreview } from '../lib/doctor';

  let { finding, base, canWrite, close, applied }: {
    finding: Finding;
    base: number;
    canWrite: boolean;
    close: () => void;
    applied: () => Promise<void>;
  } = $props();

  let open = $state(true);
  let preview = $state.raw<FixPreview | null>(null);
  let busy = $state(false);
  let error = $state('');
  let stale = $state(false);
  const request = $derived({ base, id: finding.id, subject: finding.subject });
  const ready = $derived(preview?.plan.valid && preview.plan.edits.length > 0 && !!preview.digest);

  async function submit(confirm: boolean) {
    if (!canWrite || !finding.auto_fix || busy || stale) return;
    busy = true;
    error = '';
    try {
      if (!confirm) {
        preview = await api.doctorPreview(request);
      } else if (preview && ready) {
        const result = await api.doctorApply(request, preview.digest);
        toast(`Applied version ${result.version}. Open History to roll back.`);
        await applied();
      }
    } catch (e) {
      preview = null;
      stale = e instanceof ApiError && e.status === 409;
      error = stale ? 'The gateway changed. Close this window and run checks again.' : errorMessage(e);
    } finally {
      busy = false;
    }
  }
</script>

<Modal bind:open onclose={close} dismissable={!busy} title={finding.title} description="{finding.id} · {finding.subject}" size="lg">
  <dl class="facts mb-4 [overflow-wrap:anywhere]">
    <dt>Status</dt><dd><StatusBadge tone={tone[finding.severity]} text={labels[finding.severity]} /> · {finding.basis}</dd>
    {#if finding.evidence}<dt>Observed</dt><dd class="mono">{finding.evidence}</dd>{/if}
    {#if finding.expected}<dt>Expected</dt><dd>{finding.expected}</dd>{/if}
    {#if finding.explanation}<dt>Why it matters</dt><dd>{finding.explanation}</dd>{/if}
    {#if finding.fix}<dt>Suggested fix</dt><dd>{finding.fix}</dd>{/if}
    {#if finding.risk}<dt>Risk</dt><dd class="text-warn">{finding.risk}</dd>{/if}
  </dl>
  {#if preview}
    <h3 class="h2">Proposed changes to version {base}</h3>
    <p class="mt-1 mb-3 text-muted">Nothing has changed yet. Applying creates a new version on the running gateway.</p>
    {#each preview.plan.edits as edit, i (i)}
      <div class="mb-3 overflow-hidden rounded-md border border-line font-mono text-xs [overflow-wrap:anywhere]">
        <p class="bg-sunken px-3 py-2">{edit.pointer}</p>
        <p class="bg-bad/10 px-3 py-1">− {edit.before === null ? '(unset)' : JSON.stringify(edit.before)}</p>
        <p class="bg-ok/10 px-3 py-1">+ {JSON.stringify(edit.after)}</p>
      </div>
    {/each}
    {#if ready}<StatusBadge tone="ok" text="Validation passed" />
    {:else}<ErrorBanner message={preview.plan.errors?.join(' ') || 'No valid edits to apply.'} />{/if}
  {/if}
  <ErrorBanner message={error} />
  <div class="mt-5 flex flex-wrap justify-end gap-2">
    <button class="btn" disabled={busy} onclick={() => (open = false)}>{preview ? 'Cancel' : 'Close'}</button>
    {#if canWrite && finding.auto_fix && !stale}
      {#if !preview}
        <button class="btn btn-primary" disabled={busy} onclick={() => submit(false)}>Preview fix</button>
      {:else if ready}
        <button class="btn btn-primary" disabled={busy} onclick={() => submit(true)}>Confirm and apply</button>
      {/if}
    {/if}
  </div>
</Modal>
