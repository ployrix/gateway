<script lang="ts">
  import type { HTMLInputAttributes } from 'svelte/elements';
  import Icon from './Icon.svelte';

  // A password or token field with a show/hide button. Layout classes go on
  // the wrapper (`class`); everything else is passed to the <input>.
  let {
    value = $bindable(''),
    shown = $bindable(false),
    mono = false,
    class: klass = '',
    ...rest
  }: Omit<HTMLInputAttributes, 'type' | 'value' | 'class'> & {
    value?: string;
    /** Whether the value is visible (bindable, e.g. to show a generated one). */
    shown?: boolean;
    mono?: boolean;
    class?: string;
  } = $props();
</script>

<div class="relative {klass}">
  <input {...rest} class="input w-full pr-10 {mono ? 'mono' : ''}" type={shown ? 'text' : 'password'} bind:value />
  <button
    type="button"
    class="absolute inset-y-0 right-0 grid w-9 place-items-center rounded-r-md text-muted hover:text-fg focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-accent"
    onclick={() => (shown = !shown)}
    aria-label={shown ? 'Hide' : 'Show'}
    aria-pressed={shown}
    title={shown ? 'Hide' : 'Show'}
  >
    <Icon name={shown ? 'eye-off' : 'eye'} class="size-4" />
  </button>
</div>
