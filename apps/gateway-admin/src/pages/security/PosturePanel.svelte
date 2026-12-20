<script lang="ts">
  import { onMount } from 'svelte';
  import PageState from '../../components/PageState.svelte';
  import Panel from '../../components/Panel.svelte';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import { api, type Posture, type PostureLevel } from '../../lib/api';
  import { dateTime } from '../../lib/format';
  import { Loader } from '../../lib/loader.svelte';

  // The panel's own posture. The gateway's configuration is checked by
  // Doctor (its Security tab); this screen does not repeat those checks.
  const posture = new Loader<Posture>(() => api.posture());
  onMount(() => void posture.run());

  const order: Record<PostureLevel, number> = { critical: 0, warning: 1, recommendation: 2, ok: 3 };
  const tone = { critical: 'bad', warning: 'warn', recommendation: 'neutral', ok: 'ok' } as const;
  const label = { critical: 'Critical', warning: 'Warning', recommendation: 'Recommendation', ok: 'OK' };
  const checks = $derived([...(posture.data?.checks ?? [])].sort((a, b) => order[a.level] - order[b.level] || a.id.localeCompare(b.id)));
  const open = $derived(checks.filter((c) => c.level !== 'ok').length);
</script>

{#if posture.loading && !posture.data}
  <PageState kind="loading" />
{:else if posture.kind !== 'ready'}
  <PageState kind={posture.kind === 'denied' ? 'denied' : 'error'} message={posture.message} onretry={() => posture.run()} />
{:else if posture.data}
  <div class="flex flex-col gap-4">
    <Panel title="Panel posture" description={`${open ? `${open} item(s) to look at` : 'Nothing to fix'} · checked ${dateTime(posture.data.checked_at)}`} flush>
      {#snippet actions()}<button type="button" class="btn btn-sm" onclick={() => posture.run()} disabled={posture.loading}>Check again</button>{/snippet}
      <ul class="divide-y divide-line">
        {#each checks as c (c.id)}
          <li class="flex flex-col gap-1 px-4 py-3 sm:flex-row sm:items-start sm:gap-4">
            <div class="w-36 shrink-0"><StatusBadge tone={tone[c.level]} text={label[c.level]} /></div>
            <div class="min-w-0 flex-1">
              <p class="font-medium">{c.title} <span class="mono text-[13px] text-muted">{c.id}</span></p>
              <p class="text-sm break-words text-muted">{c.detail}</p>
              {#if c.fix}<p class="mt-1 text-sm">{c.fix}</p>{/if}
            </div>
            {#if c.link && c.level !== 'ok'}<a class="btn btn-sm shrink-0" href={c.link}>Open</a>{/if}
          </li>
        {/each}
      </ul>
    </Panel>
    <Panel title="Gateway configuration" description="TLS, HSTS, security headers, cookies, HTTPS redirects and key files are checked by Doctor.">
      <a class="btn btn-sm" href="#/doctor/security">Open Doctor's security checks</a>
    </Panel>
  </div>
{/if}
