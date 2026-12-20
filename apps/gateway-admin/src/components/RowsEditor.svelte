<script lang="ts">
  import type { Row } from '../lib/middleware';

  // Name and value rows (headers). Empty rows are ignored when saved.
  let {
    rows = $bindable([]),
    errors = {},
    prefix,
    legend,
    hint = '',
    namePlaceholder = 'Header name',
    valuePlaceholder = 'Value',
    addLabel = 'Add header',
  }: { rows?: Row[]; errors?: Record<string, string>; prefix: string; legend: string; hint?: string; namePlaceholder?: string; valuePlaceholder?: string; addLabel?: string } = $props();
</script>

<fieldset class="m-0 min-w-0 border-0 p-0">
  <legend class="label">{legend}</legend>
  {#if rows.length}
    <div class="flex flex-col gap-2">
      {#each rows as r, i (i)}
        <div class="grid grid-cols-[1fr_1fr_auto] items-start gap-2">
          <input class="input mono" aria-label="{legend} {i + 1} name" placeholder={namePlaceholder} bind:value={r.name} autocomplete="off" autocapitalize="off" spellcheck="false" aria-invalid={!!errors[`${prefix}.${i}`]} />
          <input class="input mono" aria-label="{legend} {i + 1} value" placeholder={valuePlaceholder} bind:value={r.value} autocomplete="off" autocapitalize="off" spellcheck="false" />
          <button type="button" class="btn btn-sm" aria-label="Remove {legend} {i + 1}" onclick={() => (rows = rows.filter((_, j) => j !== i))}>Remove</button>
          {#if errors[`${prefix}.${i}`]}<p class="field-error col-span-3 mt-0">{errors[`${prefix}.${i}`]}</p>{/if}
        </div>
      {/each}
    </div>
  {/if}
  {#if errors[prefix]}<p class="field-error" role="alert">{errors[prefix]}</p>{/if}
  <button type="button" class="btn btn-sm mt-2" onclick={() => (rows = [...rows, { name: '', value: '' }])}>{addLabel}</button>
  {#if hint}<p class="field-hint">{hint}</p>{/if}
</fieldset>
