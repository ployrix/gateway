<script lang="ts">
  import type { Row } from '../lib/middleware';

  // Name and value rows (headers). Empty rows are ignored when saved.
  // `expressions`: each row says whether its value is one to compare with
  // or a regular expression.
  let {
    rows = $bindable([]),
    errors = {},
    prefix,
    legend,
    hint = '',
    namePlaceholder = 'Header name',
    valuePlaceholder = 'Value',
    addLabel = 'Add header',
    expressions = false,
  }: { rows?: Row[]; errors?: Record<string, string>; prefix: string; legend: string; hint?: string; namePlaceholder?: string; valuePlaceholder?: string; addLabel?: string; expressions?: boolean } = $props();
</script>

<fieldset class="m-0 min-w-0 border-0 p-0">
  <legend class="label">{legend}</legend>
  {#if rows.length}
    <div class="flex flex-col gap-2">
      {#each rows as r, i (i)}
        <div class="grid items-start gap-2 {expressions ? 'grid-cols-[1fr_auto] sm:grid-cols-[1fr_auto_1fr_auto]' : 'grid-cols-[1fr_1fr_auto]'}">
          <input class="input mono" aria-label="{legend} {i + 1} name" placeholder={namePlaceholder} bind:value={r.name} autocomplete="off" autocapitalize="off" spellcheck="false" aria-invalid={!!errors[`${prefix}.${i}`]} />
          {#if expressions}
            <select class="input w-auto" aria-label="{legend} {i + 1} comparison" value={r.regex ? 'regex' : 'value'} onchange={(e) => (r.regex = e.currentTarget.value === 'regex')}>
              <option value="value">is exactly</option>
              <option value="regex">matches</option>
            </select>
          {/if}
          <input class="input mono" aria-label="{legend} {i + 1} value" placeholder={r.regex ? 'Regular expression' : valuePlaceholder} bind:value={r.value} autocomplete="off" autocapitalize="off" spellcheck="false" />
          <button type="button" class="btn btn-sm" aria-label="Remove {legend} {i + 1}" onclick={() => (rows = rows.filter((_, j) => j !== i))}>Remove</button>
          {#if errors[`${prefix}.${i}`]}<p class="field-error col-span-full mt-0">{errors[`${prefix}.${i}`]}</p>{/if}
        </div>
      {/each}
    </div>
  {/if}
  {#if errors[prefix]}<p class="field-error" role="alert">{errors[prefix]}</p>{/if}
  <button type="button" class="btn btn-sm mt-2" onclick={() => (rows = [...rows, { name: '', value: '' }])}>{addLabel}</button>
  {#if hint}<p class="field-hint">{hint}</p>{/if}
</fieldset>
