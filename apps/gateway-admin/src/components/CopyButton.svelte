<script lang="ts">
  import { copyText } from '../lib/clipboard';
  import { toast } from '../lib/dialogs.svelte';
  import Icon from './Icon.svelte';
  let { text, label = 'Copy', what = 'Copied' }: { text: string; label?: string; what?: string } = $props();
  async function copy() {
    if (await copyText(text)) toast(`${what}.`);
    else toast('Copy failed; select the text and copy it by hand.', 'error');
  }
</script>

<button type="button" class="btn btn-sm" onclick={copy}><Icon name="copy" class="size-3.5" />{label}</button>
