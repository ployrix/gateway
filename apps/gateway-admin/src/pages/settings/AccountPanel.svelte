<script lang="ts">
  import EnrollFlow from '../../components/EnrollFlow.svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Field from '../../components/Field.svelte';
  import Icon from '../../components/Icon.svelte';
  import PasswordInput from '../../components/PasswordInput.svelte';
  import Panel from '../../components/Panel.svelte';
  import PasskeysPanel from './PasskeysPanel.svelte';
  import RecoveryCodes from '../../components/RecoveryCodes.svelte';
  import { api, errorMessage } from '../../lib/api';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import { dateTime } from '../../lib/format';
  import { session } from '../../lib/session.svelte';

  let current = $state('');
  let next = $state('');
  let pwError = $state('');
  let busy = $state(false);
  let codes = $state<string[] | null>(null);
  let replacing = $state(false);
  let codeError = $state('');

  async function changePassword(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    pwError = '';
    try {
      await api.changePassword(current, next);
      current = '';
      next = '';
      session.me = await api.me();
      toast('Password changed. Your other sessions were signed out.');
    } catch (err) {
      pwError = errorMessage(err);
    } finally {
      busy = false;
    }
  }
  async function regenerate() {
    if (!(await confirmAction({ title: 'Generate new recovery codes?', message: 'The current codes stop working. You must save the new ones.', confirmLabel: 'Generate' }))) return;
    codeError = '';
    try {
      codes = (await api.regenerateCodes()).recovery_codes;
      session.me = await api.me();
    } catch (e) {
      codeError = errorMessage(e);
    }
  }
  async function enrolled() {
    replacing = false;
    session.me = await api.me();
    toast('Authenticator replaced.');
  }
  const me = $derived(session.me);
</script>

<div class="flex max-w-3xl flex-col gap-4">
  <Panel title="Account">
    <dl class="facts">
      <dt>Email</dt><dd>{me?.user.email}</dd>
      <dt>Role</dt><dd class="capitalize">{me?.user.role}</dd>
      <dt>Created</dt><dd>{dateTime(me?.user.created_at)}</dd>
    </dl>
  </Panel>

  <Panel title="Password" description="Changing your password signs out every other browser where you are signed in.">
    {#if me?.user.password_breached}
      <p class="mb-3.5 flex items-start gap-2 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="alert">
        <Icon name="alert" class="mt-0.5 text-warn" />
        <span>Your current password appears in known data breaches. Choose a new one that you do not use anywhere else.</span>
      </p>
    {/if}
    <form class="flex max-w-md flex-col gap-3.5" onsubmit={changePassword} novalidate>
      <Field id="acc-cur" label="Current password"><PasswordInput id="acc-cur" autocomplete="current-password" bind:value={current} required /></Field>
      <Field id="acc-new" label="New password" hint="At least 12 characters. Passwords found in known data breaches are refused."><PasswordInput id="acc-new" autocomplete="new-password" bind:value={next} required /></Field>
      <ErrorBanner message={pwError} />
      <div><button class="btn btn-primary" disabled={busy || !current || !next}>Change password</button></div>
    </form>
  </Panel>

  <Panel title="Recovery codes">
    {#if codes}
      <RecoveryCodes {codes} action="Done" ondone={() => (codes = null)} />
    {:else}
      <div class="flex flex-col gap-3">
        <p class="text-muted">{me?.recovery_codes_left ?? 0} unused recovery code{me?.recovery_codes_left === 1 ? '' : 's'} left. Generating new codes makes the old ones stop working.</p>
        <ErrorBanner message={codeError} />
        <div><button class="btn" onclick={regenerate}>Generate new codes</button></div>
      </div>
    {/if}
  </Panel>

  <PasskeysPanel />

  <Panel title="Authenticator">
    {#if replacing}
      <EnrollFlow replacing ondone={enrolled} />
      <div class="mt-3"><button class="btn btn-ghost btn-sm" onclick={() => (replacing = false)}>Cancel</button></div>
    {:else}
      <div class="flex flex-col gap-3">
        <p class="text-muted">Replace the authenticator app that produces your sign-in codes. You will get new recovery codes.</p>
        <div><button class="btn" onclick={() => (replacing = true)}>Replace authenticator</button></div>
      </div>
    {/if}
  </Panel>
</div>
