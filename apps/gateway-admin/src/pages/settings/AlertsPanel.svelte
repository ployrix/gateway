<script lang="ts">
  import { onMount } from 'svelte';
  import DataTable from '../../components/DataTable.svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Field from '../../components/Field.svelte';
  import Panel from '../../components/Panel.svelte';
  import PanelState from '../../components/PanelState.svelte';
  import PasswordInput from '../../components/PasswordInput.svelte';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import { alertRows, alertState, KIND_LABEL, parseRecipients, testResult, webhookHint } from '../../lib/alerts';
  import { api, errorMessage } from '../../lib/api';
  import { toast } from '../../lib/dialogs.svelte';
  import { dateTime } from '../../lib/format';
  import { Loader } from '../../lib/loader.svelte';
  import { session } from '../../lib/session.svelte';
  import type { Column } from '../../lib/table';
  import type { Alert, AlertKind, Alerts, AlertSettings, AlertSettingsView, WebhookFormat } from '../../lib/types';

  const list = new Loader<Alerts>(() => api.alerts());
  const settings = new Loader<AlertSettingsView>(() => api.alertSettings());
  const canSettings = $derived(session.can('settings'));
  // Who hears of problems is an owner's decision (the server checks this too).
  const owner = $derived(session.me?.user.role === 'owner');

  let enabled = $state(true);
  let recipients = $state('');
  let muted = $state<AlertKind[]>([]);
  let hook = $state<WebhookFormat | ''>('');
  let url = $state('');
  let chat = $state('');
  let busy = $state(false);
  let error = $state('');

  async function read() {
    await settings.run(true);
    const s = settings.data?.settings;
    if (!s) return;
    enabled = s.enabled;
    recipients = s.recipients.join('\n');
    muted = s.muted;
    hook = s.webhook?.format ?? '';
    chat = s.webhook?.chat ?? '';
    url = '';
  }
  onMount(() => {
    void list.run();
    if (canSettings) void read();
    const id = setInterval(() => void list.run(true), 15_000);
    return () => clearInterval(id);
  });

  const v = $derived(settings.data);
  const stored = $derived(v?.webhook_host ?? null);
  const mayTest = $derived(owner && ((v?.mail_configured ?? false) || stored !== null));

  async function save(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = '';
    try {
      const body: AlertSettings = { enabled, recipients: parseRecipients(recipients), muted, webhook: hook ? { format: hook } : null };
      if (body.webhook && url.trim()) body.webhook.url = url.trim();
      if (body.webhook && hook === 'telegram') body.webhook.chat = chat.trim();
      await api.saveAlertSettings(body);
      toast('Alert settings saved.');
      await Promise.all([read(), list.run(true)]);
    } catch (err) {
      error = errorMessage(err);
    } finally {
      busy = false;
    }
  }
  async function test() {
    busy = true;
    try {
      const r = testResult(await api.testAlerts());
      toast(r.text, r.ok ? 'success' : 'error');
    } catch (e) {
      toast(errorMessage(e), 'error');
    } finally {
      busy = false;
    }
  }
  const setKind = (k: AlertKind, on: boolean) => (muted = on ? muted.filter((m) => m !== k) : [...muted, k]);

  const rows = $derived(list.data ? alertRows(list.data) : []);
  const cols: Column<Alert>[] = [
    { id: 'state', label: 'State', sort: (r) => (r.ended_at === null ? (r.critical ? 0 : 1) : 2), class: 'whitespace-nowrap' },
    { id: 'title', label: 'Problem', sort: (r) => r.title },
    { id: 'kind', label: 'About', sort: (r) => r.kind, class: 'hidden md:table-cell whitespace-nowrap' },
    { id: 'opened', label: 'Since', sort: (r) => r.opened_at, class: 'whitespace-nowrap' },
    { id: 'ended', label: 'Until', sort: (r) => r.ended_at ?? undefined, class: 'hidden sm:table-cell whitespace-nowrap' },
  ];
</script>

<div class="flex flex-col gap-5">
  <PanelState loader={list} what="alerts">
    {#snippet children(a: Alerts)}
      {#if !a.enabled}
        <div class="rounded-lg border border-warn/30 bg-warn-soft px-4 py-3" role="status"><p><span class="font-semibold text-warn">Alerts are off.</span> Problems are neither recorded nor told.</p></div>
      {:else if !a.told}
        <div class="rounded-lg border border-warn/30 bg-warn-soft px-4 py-3" role="status">
          <p><span class="font-semibold text-warn">Nobody is told yet.</span> Problems are recorded here. Set up <a class="underline underline-offset-2" href="#/settings/email">email</a> or a webhook below to hear of them.</p>
        </div>
      {/if}
      <DataTable label="Alerts" {rows} columns={cols} key={(r) => String(r.id)} text={(r) => `${r.title} ${r.detail} ${KIND_LABEL[r.kind]}`} searchPlaceholder="Search alerts…" pageSize={20} empty={{ title: 'No problems so far', text: 'The panel looks every 30 seconds. A problem that lasts shows up here.' }}>
        {#snippet cell(r, c)}
          {#if c.id === 'state'}<StatusBadge {...alertState(r)} />
          {:else if c.id === 'title'}<span class="font-medium break-words">{r.title}</span><span class="block text-[13px] text-muted [overflow-wrap:anywhere]">{r.detail}</span>
          {:else if c.id === 'kind'}{KIND_LABEL[r.kind]}
          {:else if c.id === 'opened'}<span class="tabular-nums">{dateTime(r.opened_at)}</span>
          {:else}<span class="tabular-nums">{r.ended_at === null ? '' : dateTime(r.ended_at)}</span>{/if}
        {/snippet}
      </DataTable>
    {/snippet}
  </PanelState>

  {#if canSettings}
    <PanelState loader={settings} what="alert settings">
      {#snippet children(s: AlertSettingsView)}
        <Panel title="Who is told" description="Works without settings: once email is set up, every owner is told.">
          <form class="flex max-w-md flex-col gap-3.5" onsubmit={(e) => { if (owner) void save(e); else e.preventDefault(); }} novalidate>
            <fieldset class="m-0 flex min-w-0 flex-col gap-3.5 border-0 p-0" disabled={!owner}>
              <label class="flex items-center gap-2"><input type="checkbox" bind:checked={enabled} />Watch the installation and tell about problems</label>
              <Field id="al-to" label="Email to" hint={s.mail_configured ? `One address per line. Empty: every owner. Now: ${s.sent_to.join(', ') || 'nobody'}.` : 'One address per line. Empty: every owner. Email is not set up yet.'}>
                <textarea id="al-to" class="input min-h-16" rows="2" bind:value={recipients} placeholder="ops@example.com" spellcheck="false" autocapitalize="off"></textarea>
              </Field>
              <Field id="al-hook" label="Webhook">
                <select id="al-hook" class="input" bind:value={hook}>
                  <option value="">None</option>
                  <option value="slack">Slack or Mattermost</option>
                  <option value="discord">Discord</option>
                  <option value="telegram">Telegram</option>
                  <option value="json">JSON, for your own program</option>
                </select>
              </Field>
              {#if hook}
                <Field id="al-url" label="Webhook URL" hint={stored ? `Write-only. One is stored (${stored}); leave empty to keep it. ${webhookHint(hook)}` : `Write-only. ${webhookHint(hook)}`}>
                  <PasswordInput id="al-url" autocomplete="off" bind:value={url} placeholder={stored ? 'Unchanged' : 'https://'} />
                </Field>
                {#if hook === 'telegram'}
                  <Field id="al-chat" label="Chat" hint="The number of the chat, or @name of a channel the bot may write to."><input id="al-chat" class="input" autocomplete="off" bind:value={chat} placeholder="-1001234567890" /></Field>
                {/if}
              {/if}
              <fieldset class="m-0 min-w-0 border-0 p-0">
                <legend class="label">Tell about</legend>
                <div class="grid gap-1.5 sm:grid-cols-2">
                  {#each s.kinds as k (k)}
                    <label class="flex items-center gap-2"><input type="checkbox" checked={!muted.includes(k)} onchange={(e) => setKind(k, e.currentTarget.checked)} />{KIND_LABEL[k]}</label>
                  {/each}
                </div>
              </fieldset>
            </fieldset>
            {#if !owner}<p class="text-xs text-muted">Read-only: only owners change who is told.</p>{/if}
            <ErrorBanner message={error} />
            {#if owner}
              <div class="flex flex-wrap gap-2">
                <button class="btn btn-primary" disabled={busy}>Save</button>
                <button type="button" class="btn" onclick={test} disabled={busy || !mayTest}>Send test alert</button>
              </div>
              <p class="text-xs text-muted">The test uses the saved settings.</p>
            {/if}
          </form>
        </Panel>
      {/snippet}
    </PanelState>
  {/if}
</div>
