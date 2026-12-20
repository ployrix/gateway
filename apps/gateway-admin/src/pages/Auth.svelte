<script lang="ts">
  import AuthCard from '../components/AuthCard.svelte';
  import EnrollFlow from '../components/EnrollFlow.svelte';
  import ErrorBanner from '../components/ErrorBanner.svelte';
  import Field from '../components/Field.svelte';
  import PasswordInput from '../components/PasswordInput.svelte';
  import { api, errorMessage } from '../lib/api';
  import { go, router } from '../lib/router.svelte';
  import { session } from '../lib/session.svelte';
  import { assertionJson, passkeysSupported, promptError, requestOptions } from '../lib/webauthn';

  let view = $state<'main' | 'forgot'>('main');
  let email = $state('');
  let password = $state('');
  let setupToken = $state('');
  let code = $state('');
  let useRecovery = $state(false);
  let error = $state('');
  let info = $state('');
  let busy = $state(false);
  let resetToken = $state(router.takeQuery('token'));
  let newPassword = $state('');
  // At the second step: whether this account can use a passkey instead.
  let passkey = $state(false);

  $effect(() => {
    if (session.phase !== 'mfa' || !passkeysSupported()) {
      passkey = false;
      return;
    }
    let live = true;
    api.authState().then(
      (s) => live && (passkey = !!s.session.passkey),
      () => live && (passkey = false),
    );
    return () => {
      live = false;
    };
  });

  async function run(fn: () => Promise<void>) {
    busy = true;
    error = '';
    try {
      await fn();
    } catch (e) {
      error = errorMessage(e);
    } finally {
      busy = false;
    }
  }
  const setup = (e: SubmitEvent) => {
    e.preventDefault();
    return run(async () => {
      const r = await api.setup(setupToken.trim(), email.trim(), password);
      password = '';
      setupToken = '';
      session.step(r.next);
    });
  };
  const login = (e: SubmitEvent) => {
    e.preventDefault();
    return run(async () => {
      const r = await api.login(email.trim(), password);
      password = '';
      session.step(r.next);
    });
  };
  const mfa = (e: SubmitEvent) => {
    e.preventDefault();
    return run(async () => {
      await api.mfa(useRecovery ? { recovery_code: code.trim() } : { code: code.trim() });
      code = '';
      await session.signedIn();
    });
  };
  const withPasskey = () =>
    run(async () => {
      const options = await api.mfaPasskeyBegin();
      let cred: Credential | null;
      try {
        cred = await navigator.credentials.get(requestOptions(options));
      } catch (err) {
        throw new Error(promptError(err), { cause: err });
      }
      if (!cred) throw new Error('No passkey was used.');
      await api.mfaPasskey(assertionJson(cred as PublicKeyCredential));
      await session.signedIn();
    });
  const forgot = (e: SubmitEvent) => {
    e.preventDefault();
    return run(async () => {
      info = (await api.forgot(email.trim())).message;
    });
  };
  const reset = (e: SubmitEvent) => {
    e.preventDefault();
    return run(async () => {
      await api.reset(resetToken ?? '', newPassword);
      newPassword = '';
      resetToken = null;
      info = 'Password changed. Sign in with the new password.';
      go('overview');
      await session.load();
    });
  };
</script>

{#if router.page === 'reset' || resetToken}
  <AuthCard title="Choose a new password">
    <form class="flex flex-col gap-3.5" onsubmit={reset} novalidate>
      <p class="text-muted">Your two-factor authentication stays as it is.</p>
      <Field id="reset-pw" label="New password" hint="At least 12 characters.">
        <PasswordInput id="reset-pw" autocomplete="new-password" bind:value={newPassword} required />
      </Field>
      {#if !resetToken}<ErrorBanner message="This link has no token; ask for a new one." />{/if}
      <ErrorBanner message={error} />
      <button class="btn btn-primary w-full" disabled={busy || !resetToken || !newPassword}>Set password</button>
      <p class="text-center"><a class="link" href="#/overview">Back to sign in</a></p>
    </form>
  </AuthCard>
{:else if session.phase === 'setup'}
  <AuthCard title="Set up the admin panel">
    <form class="flex flex-col gap-3.5" onsubmit={setup} novalidate>
      <p class="text-muted">Create the first owner account.</p>
      <Field id="setup-token" label="Setup token" hint="The one-time token is in the file setup-token in the admin server's data directory. Read it there, on the server.">
        <input id="setup-token" class="input mono" bind:value={setupToken} autocomplete="off" required />
      </Field>
      <Field id="setup-email" label="Email">
        <input id="setup-email" class="input" type="email" autocomplete="username" bind:value={email} required />
      </Field>
      <Field id="setup-pw" label="Password" hint="At least 12 characters.">
        <PasswordInput id="setup-pw" autocomplete="new-password" bind:value={password} required />
      </Field>
      <ErrorBanner message={error} />
      <button class="btn btn-primary w-full" disabled={busy}>Create owner</button>
    </form>
  </AuthCard>
{:else if session.phase === 'mfa'}
  <AuthCard title="Two-factor code">
    <form class="flex flex-col gap-3.5" onsubmit={mfa} novalidate>
      {#if passkey}
        <button type="button" class="btn btn-primary w-full" onclick={withPasskey} disabled={busy}>Use a passkey</button>
        <p class="text-center text-muted">or enter a code</p>
      {/if}
      {#if !passkey}<p class="text-muted">Enter the code from your authenticator app.</p>{/if}
      <Field id="mfa-code" label={useRecovery ? 'Recovery code' : '6-digit code'}>
        <!-- svelte-ignore a11y_autofocus -->
        <input id="mfa-code" class="input mono" bind:value={code} autocomplete="one-time-code" inputmode={useRecovery ? 'text' : 'numeric'} autofocus required />
      </Field>
      <label class="flex items-center gap-2"><input type="checkbox" bind:checked={useRecovery} /> Use a recovery code instead</label>
      <ErrorBanner message={error} />
      <button class={['btn w-full', !passkey && 'btn-primary']} disabled={busy || !code}>Verify</button>
      <button type="button" class="btn btn-ghost w-full" onclick={() => session.signOut()}>Cancel</button>
    </form>
  </AuthCard>
{:else if session.phase === 'enroll'}
  <AuthCard title="Set up two-factor authentication">
    <EnrollFlow ondone={() => session.signedIn()} />
  </AuthCard>
{:else if view === 'forgot'}
  <AuthCard title="Reset your password">
    <form class="flex flex-col gap-3.5" onsubmit={forgot} novalidate>
      <p class="text-muted">We email a link if email is set up on this server.</p>
      <Field id="forgot-email" label="Email" hint={session.emailRecovery ? '' : 'Email is not set up on this server, so no link can be sent. Ask an owner to reset your password.'}>
        <input id="forgot-email" class="input" type="email" autocomplete="username" bind:value={email} required />
      </Field>
      <ErrorBanner message={error} />
      {#if info}<p role="status">{info}</p>{/if}
      <button class="btn btn-primary w-full" disabled={busy}>Send link</button>
      <button type="button" class="btn btn-ghost w-full" onclick={() => ((view = 'main'), (info = ''), (error = ''))}>Back</button>
    </form>
  </AuthCard>
{:else}
  <AuthCard title="Sign in to Ployrix Gateway">
    <form class="flex flex-col gap-3.5" onsubmit={login} novalidate>
      <Field id="login-email" label="Email">
        <input id="login-email" class="input" type="email" autocomplete="username" bind:value={email} required />
      </Field>
      <Field id="login-pw" label="Password">
        <PasswordInput id="login-pw" autocomplete="current-password" bind:value={password} required />
      </Field>
      <ErrorBanner message={error || session.error} />
      {#if info}<p role="status">{info}</p>{/if}
      <button class="btn btn-primary w-full" disabled={busy}>Sign in</button>
      <button type="button" class="link self-center" onclick={() => ((view = 'forgot'), (error = ''), (info = ''))}>Forgot password?</button>
    </form>
  </AuthCard>
{/if}
