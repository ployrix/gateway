<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { api, errorMessage } from '../lib/api';
  import type { Enrollment } from '../lib/types';
  import CopyButton from './CopyButton.svelte';
  import ErrorBanner from './ErrorBanner.svelte';
  import Field from './Field.svelte';
  import RecoveryCodes from './RecoveryCodes.svelte';

  let { replacing = false, ondone }: { replacing?: boolean; ondone: () => void } = $props();

  let step = $state<'verify' | 'scan' | 'codes'>(untrack(() => replacing) ? 'verify' : 'scan');
  let enrollment = $state<Enrollment | null>(null);
  let current = $state('');
  let useRecovery = $state(false);
  let code = $state('');
  let codes = $state<string[]>([]);
  let error = $state('');
  let busy = $state(false);

  async function begin(e?: SubmitEvent) {
    e?.preventDefault();
    busy = true;
    error = '';
    try {
      enrollment = await api.enrollBegin(replacing ? (useRecovery ? { recovery_code: current.trim() } : { code: current.trim() }) : undefined);
      step = 'scan';
    } catch (err) {
      error = errorMessage(err);
    } finally {
      busy = false;
    }
  }
  async function confirm(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = '';
    try {
      codes = (await api.enrollConfirm(code.trim())).recovery_codes;
      step = 'codes';
    } catch (err) {
      error = errorMessage(err);
    } finally {
      busy = false;
    }
  }
  onMount(() => {
    if (!replacing) void begin();
  });
</script>

{#if step === 'verify'}
  <form class="flex max-w-sm flex-col gap-3.5" onsubmit={begin} novalidate>
    <p class="text-muted">To replace your authenticator, first enter a current code{useRecovery ? ' (a recovery code)' : ''}.</p>
    <Field id="enroll-current" label={useRecovery ? 'Recovery code' : 'Current 6-digit code'}>
      <input id="enroll-current" class="input mono" bind:value={current} autocomplete="one-time-code" inputmode={useRecovery ? 'text' : 'numeric'} required />
    </Field>
    <label class="flex items-center gap-2"><input type="checkbox" bind:checked={useRecovery} /> Use a recovery code instead</label>
    <ErrorBanner message={error} />
    <div><button class="btn btn-primary" disabled={busy || !current}>Continue</button></div>
  </form>
{:else if step === 'scan'}
  {#if enrollment}
    <form class="flex max-w-sm flex-col gap-3.5" onsubmit={confirm} novalidate>
      <p class="text-muted">Scan this code with an authenticator app, or type the key by hand.</p>
      <svg class="size-44 rounded-lg border border-line bg-white p-2" viewBox="0 0 {enrollment.qr.side} {enrollment.qr.side}" role="img" aria-label="Authenticator QR code" shape-rendering="crispEdges">
        <rect width={enrollment.qr.side} height={enrollment.qr.side} fill="#fff" />
        <path d={enrollment.qr.path} fill="#000" />
      </svg>
      <div class="flex items-center gap-2"><code class="mono min-w-0 flex-1 rounded-lg border border-line bg-sunken px-2.5 py-1.5 break-all">{enrollment.secret}</code><CopyButton text={enrollment.secret} label="Copy key" what="Key copied" /></div>
      <Field id="enroll-code" label="Code from the app">
        <input id="enroll-code" class="input mono" bind:value={code} autocomplete="one-time-code" inputmode="numeric" maxlength="8" required />
      </Field>
      <ErrorBanner message={error} />
      <div><button class="btn btn-primary" disabled={busy || !code}>Confirm</button></div>
    </form>
  {:else if error}
    <ErrorBanner message={error} />
  {:else}
    <p class="text-muted" role="status">Preparing…</p>
  {/if}
{:else}
  <RecoveryCodes {codes} {ondone} />
{/if}
