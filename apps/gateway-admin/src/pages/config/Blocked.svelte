<script lang="ts">
  import type { ConfigDraft } from '../../lib/draft.svelte';

  // Shown instead of a form tab while the JSON cannot be read.
  let { draft }: { draft: ConfigDraft } = $props();
</script>

<div class="rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="alert">
  <strong>The forms are off while the JSON has an error.</strong>
  {draft.problem ? `Line ${draft.problem.line}, column ${draft.problem.column}: ${draft.problem.message}` : ''}
  <a class="link" href="#/config/json">Fix it in the JSON tab</a> or discard your edits.
</div>
