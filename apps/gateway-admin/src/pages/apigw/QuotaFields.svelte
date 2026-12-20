<script lang="ts">
  import Field from '../../components/Field.svelte';
  import { WINDOW_LABEL, WINDOWS, quotaNotice, type QuotaForm } from '../../lib/apiquota';

  // Requests per calendar window (UTC). `errors` are keyed `<prefix><window>` (quota_minute, ...).
  let {
    f = $bindable(),
    errors = {},
    id,
    prefix = 'quota_',
    disabled = false,
  }: { f: QuotaForm; errors?: Record<string, string>; id: string; prefix?: string; disabled?: boolean } = $props();

  const notice = $derived(quotaNotice(f));
</script>

<div class="grid grid-cols-2 gap-3 sm:grid-cols-4">
  {#each WINDOWS as w (w)}
    <Field id="{id}-{w}" label={WINDOW_LABEL[w]} error={errors[`${prefix}${w}`]}>
      <input id="{id}-{w}" class="input mono" inputmode="numeric" placeholder="No limit" bind:value={f[w]} {disabled} autocomplete="off" aria-invalid={!!errors[`${prefix}${w}`]} />
    </Field>
  {/each}
</div>
<p class="text-xs text-muted">Calendar windows in UTC: a counter starts again when its minute, hour, day or month begins. Refused requests are not counted. Empty: no limit in that window.</p>
{#if notice}<p class="text-xs text-warn">{notice}</p>{/if}
