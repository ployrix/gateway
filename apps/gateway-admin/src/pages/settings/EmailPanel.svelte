<script lang="ts">
  import { onMount } from 'svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Field from '../../components/Field.svelte';
  import PanelState from '../../components/PanelState.svelte';
  import PasswordInput from '../../components/PasswordInput.svelte';
  import Panel from '../../components/Panel.svelte';
  import { api, errorMessage } from '../../lib/api';
  import { toast } from '../../lib/dialogs.svelte';
  import { Loader } from '../../lib/loader.svelte';
  import { session } from '../../lib/session.svelte';
  import type { EmailSettings } from '../../lib/types';

  type Loaded = Awaited<ReturnType<typeof api.emailSettings>>;
  const loader = new Loader<Loaded>(() => api.emailSettings());
  // The mail settings decide where reset links go: only owners change them (the server
  // checks this too). An administrator reads them and may send a test message.
  const owner = $derived(session.me?.user.role === 'owner');

  let host = $state('');
  let port = $state(587);
  let security = $state<EmailSettings['security']>('starttls');
  let username = $state('');
  let password = $state('');
  let from = $state('');
  let configured = $state(false);
  let passwordSet = $state(false);
  let busy = $state(false);
  let error = $state('');

  onMount(async () => {
    await loader.run();
    const r = loader.data;
    if (!r) return;
    passwordSet = r.password_set;
    if (r.settings) {
      configured = true;
      ({ host, port, security, username, from } = r.settings);
    }
  });

  async function save(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = '';
    try {
      const body: EmailSettings = { host: host.trim(), port, security, username: username.trim(), from: from.trim() };
      if (password) body.password = password;
      await api.saveEmail(body);
      password = '';
      configured = true;
      passwordSet = passwordSet || !!body.password;
      toast('Email settings saved.');
    } catch (err) {
      error = errorMessage(err);
    } finally {
      busy = false;
    }
  }
  async function test() {
    busy = true;
    try {
      const r = await api.testEmail();
      toast(`Test message sent to ${r.sent_to}.`);
    } catch (e) {
      toast(errorMessage(e), 'error');
    } finally {
      busy = false;
    }
  }
</script>

<PanelState {loader} what="email settings">
    <Panel title="Email (SMTP)" description="Used for password reset links and security notices.{configured ? '' : ' Not set up yet, so reset links cannot be sent.'}">
      <form class="flex max-w-md flex-col gap-3.5" onsubmit={(e) => { if (owner) void save(e); else e.preventDefault(); }} novalidate>
        <fieldset class="m-0 flex min-w-0 flex-col gap-3.5 border-0 p-0" disabled={!owner}>
        <Field id="smtp-host" label="Server host"><input id="smtp-host" class="input" bind:value={host} required placeholder="smtp.example.com" /></Field>
        <div class="grid grid-cols-[6rem_minmax(0,1fr)] gap-3">
          <Field id="smtp-port" label="Port"><input id="smtp-port" class="input" type="number" min="1" max="65535" bind:value={port} required /></Field>
          <Field id="smtp-sec" label="Security">
            <select id="smtp-sec" class="input" bind:value={security}>
              <option value="starttls">STARTTLS</option>
              <option value="tls">TLS (implicit)</option>
              <option value="none">None (loopback only)</option>
            </select>
          </Field>
        </div>
        <Field id="smtp-user" label="Username"><input id="smtp-user" class="input" autocomplete="off" bind:value={username} /></Field>
        <Field id="smtp-pw" label="Password" hint={passwordSet ? 'Write-only. A password is stored; leave empty to keep it.' : 'Write-only. No password stored.'}>
          <PasswordInput id="smtp-pw" autocomplete="new-password" bind:value={password} placeholder={passwordSet ? 'Unchanged' : ''} />
        </Field>
        <Field id="smtp-from" label="From address"><input id="smtp-from" class="input" bind:value={from} required placeholder="gateway@example.com" /></Field>
        </fieldset>
        {#if !owner}<p class="text-xs text-muted">Read-only: only owners change the mail settings.</p>{/if}
        <ErrorBanner message={error} />
        <div class="flex flex-wrap gap-2">
          {#if owner}<button class="btn btn-primary" disabled={busy}>Save</button>{/if}
          <button type="button" class="btn" onclick={test} disabled={busy || !configured}>Send test message</button>
        </div>
        <p class="text-xs text-muted">The test goes to your own address and uses the saved settings.</p>
      </form>
    </Panel>
</PanelState>
