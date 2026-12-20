<script lang="ts">
  import mark from '../assets/logo-mark.webp';
  import wordDark from '../assets/logo-word-dark.webp';
  import wordLight from '../assets/logo-word-light.webp';

  // The Ployrix mark and lettering; the product is "Gateway". Sizes are fixed classes (the server's
  // CSP forbids style attributes). `size`: mark height in pixels (28, 30, 40 or 44).
  let { size = 30, word = true, onDark = false }: { size?: 28 | 30 | 40 | 44; word?: boolean; onDark?: boolean } = $props();
  const wordHeight = $derived(Math.round(size * 0.82));
  const wordWidth = $derived(Math.round((wordHeight * 266) / 88));
  const gap = { 28: 'gap-[7px]', 30: 'gap-2', 40: 'gap-2.5', 44: 'gap-[11px]' } as const;
  const nudge = { 28: 'mt-[2px]', 30: 'mt-[2px]', 40: 'mt-[3px]', 44: 'mt-[4px]' } as const;
</script>

<span class="inline-flex shrink-0 items-center {gap[size]}">
  <img src={mark} alt="" width={size} height={size} decoding="async" />
  {#if word}
    <span class="flex items-baseline gap-1.5 {nudge[size]}">
      {#if onDark}
        <img src={wordDark} alt="Ployrix" width={wordWidth} height={wordHeight} decoding="async" />
      {:else}
        <img class="logo-light" src={wordLight} alt="Ployrix" width={wordWidth} height={wordHeight} decoding="async" />
        <img class="logo-dark" src={wordDark} alt="Ployrix" width={wordWidth} height={wordHeight} decoding="async" />
      {/if}
      <span class="text-[14px] font-medium text-muted {onDark ? 'text-white/60!' : ''}">Gateway</span>
    </span>
  {/if}
</span>
