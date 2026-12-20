<script lang="ts">
  import type { Snippet } from 'svelte';

  let {
    id,
    label,
    error = '',
    hint = '',
    children,
  }: { id: string; label: string; error?: string; hint?: string; children: Snippet } = $props();
</script>

<div>
  <label class="label" for={id}>{label}</label>
  {@render children()}
  {#if hint && !error}<p id="{id}-hint" class="field-hint">{hint}</p>{/if}
  {#if error}<p id="{id}-error" class="field-error">{error}</p>{/if}
</div>
