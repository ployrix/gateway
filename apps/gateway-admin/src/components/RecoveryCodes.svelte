<script lang="ts">
  import CopyButton from './CopyButton.svelte';
  let { codes, action = 'Continue', ondone }: { codes: string[]; action?: string; ondone: () => void } = $props();
  let saved = $state(false);
</script>

<div class="flex flex-col gap-3.5">
  <p class="text-muted">Keep these recovery codes somewhere safe. Each works once if you lose your authenticator. They are shown only now.</p>
  <ul class="grid grid-cols-2 gap-1.5 rounded-lg border border-line bg-sunken p-3 font-mono text-[13.5px]">
    {#each codes as c (c)}<li>{c}</li>{/each}
  </ul>
  <div><CopyButton text={codes.join('\n')} label="Copy all" what="Recovery codes copied" /></div>
  <label class="flex items-center gap-2"><input type="checkbox" bind:checked={saved} /> I saved these codes</label>
  <div class="flex justify-end"><button type="button" class="btn btn-primary" disabled={!saved} onclick={ondone}>{action}</button></div>
</div>
