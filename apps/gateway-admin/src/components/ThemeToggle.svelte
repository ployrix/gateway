<script lang="ts">
  import { ui } from '../lib/state.svelte';
  import { applyTheme, writeTheme, type ThemePref } from '../lib/theme';
  import Icon from './Icon.svelte';

  const options = [
    { id: 'light', label: 'Light theme', icon: 'sun' },
    { id: 'dark', label: 'Dark theme', icon: 'moon' },
    { id: 'system', label: 'Match the system theme', icon: 'monitor' },
  ] as const;

  function choose(pref: ThemePref) {
    ui.theme = pref;
    writeTheme(pref);
    applyTheme(pref);
  }
</script>

<div role="group" aria-label="Color theme" class="seg">
  {#each options as o (o.id)}
    <button type="button" title={o.label} aria-label={o.label} aria-pressed={ui.theme === o.id} onclick={() => choose(o.id)}
      class="seg-item px-2!">
      <Icon name={o.icon} class="size-3.5" />
    </button>
  {/each}
</div>
