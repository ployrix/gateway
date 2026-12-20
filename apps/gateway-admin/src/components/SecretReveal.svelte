<script lang="ts">
  // A secret shown once after it is created: read-only field and a copy button.
  import Icon from './Icon.svelte';
  import { copyText } from '../lib/clipboard';
  import { toast } from '../lib/dialogs.svelte';

  let {
    id,
    label,
    value,
    what,
    copyLabel = 'Copy token',
  }: {
    id: string;
    label: string;
    value: string;
    /** Named in the toast: "API token copied." */
    what: string;
    copyLabel?: string;
  } = $props();

  async function copy() {
    if (await copyText(value)) toast(`${what} copied.`);
  }
</script>

<div>
  <label class="label" for={id}>{label}</label>
  <div class="flex flex-wrap items-center gap-2">
    <input {id} class="input mono min-w-0 flex-1" readonly {value} onfocus={(e) => e.currentTarget.select()} />
    <button type="button" class="btn btn-primary" onclick={copy}>
      <Icon name="copy" class="size-3.5" />{copyLabel}
    </button>
  </div>
</div>
