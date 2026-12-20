<script lang="ts">
  import { api, errorMessage } from '../lib/api';
  import { reauthRequest } from '../lib/session.svelte';
  import ErrorBanner from './ErrorBanner.svelte';
  import Field from './Field.svelte';
  import Modal from './Modal.svelte';
  import PasswordInput from './PasswordInput.svelte';

  let password = $state('');
  let error = $state('');
  let busy = $state(false);

  function finish(ok: boolean) {
    const r = reauthRequest.resolve;
    reauthRequest.resolve = null;
    reauthRequest.open = false;
    password = '';
    error = '';
    r?.(ok);
  }
  async function submit(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = '';
    try {
      await api.reauth(password);
      finish(true);
    } catch (err) {
      error = errorMessage(err);
    } finally {
      busy = false;
    }
  }
</script>

<Modal bind:open={reauthRequest.open} size="sm" title="Confirm your password" description="This action needs a recent password check." onclose={() => reauthRequest.resolve && finish(false)}>
  <form class="flex flex-col gap-3.5" onsubmit={submit}>
    <Field id="reauth-pw" label="Password">
      <PasswordInput id="reauth-pw" autocomplete="current-password" bind:value={password} required />
    </Field>
    <ErrorBanner message={error} />
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => finish(false)}>Cancel</button>
      <button type="submit" class="btn btn-primary" disabled={busy || !password}>Confirm</button>
    </div>
  </form>
</Modal>
