<script lang="ts">
  // A group of checkboxes under one label (listeners of a route).
  let {
    legend,
    options,
    selected = $bindable([]),
    error = '',
    hint = '',
    empty = 'Nothing to choose from.',
  }: { legend: string; options: string[]; selected?: string[]; error?: string; hint?: string; empty?: string } = $props();

  function toggle(o: string, on: boolean) {
    selected = on ? [...selected.filter((s) => s !== o), o] : selected.filter((s) => s !== o);
  }
  // A name the document no longer has stays visible so it can be unchecked.
  const all = $derived([...options, ...selected.filter((s) => !options.includes(s))]);
</script>

<fieldset class="m-0 min-w-0 border-0 p-0">
  <legend class="label">{legend}</legend>
  {#if all.length === 0}
    <p class="text-xs text-muted">{empty}</p>
  {:else}
    <div class="grid gap-1.5 sm:grid-cols-2">
      {#each all as o (o)}
        <label class="flex items-center gap-2"><input type="checkbox" checked={selected.includes(o)} onchange={(e) => toggle(o, e.currentTarget.checked)} /><code class="mono break-all">{o}</code></label>
      {/each}
    </div>
  {/if}
  {#if hint && !error}<p class="field-hint">{hint}</p>{/if}
  {#if error}<p class="field-error" role="alert">{error}</p>{/if}
</fieldset>
