<script lang="ts">
  import { comboKey, filterSuggestions, mergeSuggestions, SuggestSource } from '../lib/pathlist';
  import SuggestList from './SuggestList.svelte';

  // One value with suggestions (ARIA combobox): a host, a tenant, a sitemap path. The value is free
  // text; the list only helps. `suggest` fetches more (debounced) for what is typed.
  let {
    id,
    value = $bindable(''),
    suggestions = [],
    suggest,
    mode = 'contains',
    mono = true,
    placeholder = '',
    invalid = false,
    describedby,
    onpick,
  }: {
    id: string;
    value: string;
    /** Always offered (filtered by what is typed). */
    suggestions?: readonly string[];
    /** More suggestions for the typed text, e.g. from the gateway. */
    suggest?: (typed: string) => Promise<string[]>;
    mode?: 'prefix' | 'contains';
    mono?: boolean;
    placeholder?: string;
    invalid?: boolean;
    describedby?: string;
    /** The user chose a suggestion. */
    onpick?: (v: string) => void;
  } = $props();

  const source = new SuggestSource((q) => (suggest ? suggest(q) : Promise.resolve([])));
  let fetched = $state<string[]>([]);
  let open = $state(false);
  let active = $state(-1);
  // What was typed since the list opened; before that every suggestion is offered.
  let typed = $state(false);

  const options = $derived(filterSuggestions(mergeSuggestions(suggestions, fetched), [], typed ? value : '', mode));
  const shown = $derived(open && options.length > 0);

  function ask() {
    if (suggest) source.request(typed ? value : '', (items) => (fetched = items));
  }

  function pick(v: string) {
    value = v;
    open = false;
    active = -1;
    typed = false;
    onpick?.(v);
  }

  function keydown(e: KeyboardEvent) {
    const step = comboKey({ open: shown, active }, options.length, e.key);
    if (!step.handled) return;
    // Escape closes the list, not the dialog around it.
    e.preventDefault();
    e.stopPropagation();
    if (step.pick) {
      const v = options[active];
      if (v !== undefined) pick(v);
      return;
    }
    open = step.open;
    active = step.active;
  }
</script>

<div class="relative">
  <input
    {id}
    class="input {mono ? 'mono' : ''}"
    role="combobox"
    aria-autocomplete="list"
    aria-haspopup="listbox"
    aria-expanded={shown}
    aria-controls="{id}-list"
    aria-activedescendant={shown && active >= 0 ? `${id}-list-opt-${active}` : undefined}
    aria-invalid={invalid}
    aria-describedby={describedby}
    autocomplete="off"
    autocapitalize="off"
    spellcheck="false"
    {placeholder}
    bind:value
    oninput={() => {
      typed = true;
      open = true;
      active = -1;
      ask();
    }}
    onfocus={() => {
      typed = false;
      open = true;
      active = -1;
      ask();
    }}
    onblur={() => {
      open = false;
      active = -1;
      source.cancel();
    }}
    onkeydown={keydown}
  />
  {#if shown}<SuggestList id="{id}-list" items={options} {active} onpick={pick} />{/if}
  <span class="sr-only" aria-live="polite">{shown ? `${options.length} suggestion${options.length === 1 ? '' : 's'}` : ''}</span>
</div>
