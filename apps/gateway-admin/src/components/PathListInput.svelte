<script lang="ts">
  import { addEntries, commitTyped, comboKey, entryProblems, filterSuggestions, mergeSuggestions, problemLines, removeAt, removeLast, SuggestSource } from '../lib/pathlist';
  import SuggestList from './SuggestList.svelte';

  // A list of paths (or tags) as removable chips plus an input with suggestions (ARIA combobox).
  // Enter, comma or space adds what is typed; Backspace on an empty input removes the last chip;
  // pasted lines and words are added one by one; an entry already there is ignored. Each chip is
  // checked with `validate`: an invalid one is marked and its reason is shown under the field.
  // The parent keeps the list (it may still hold invalid chips: its own validation blocks Save).
  let {
    id,
    value,
    onchange,
    validate,
    suggestions = [],
    suggest,
    mode = 'prefix',
    max = 256,
    label,
    placeholder = '',
    describedby,
    names,
    filter,
  }: {
    id: string;
    value: readonly string[];
    onchange: (list: string[]) => void;
    /** Why an entry is not valid, or null. */
    validate?: (entry: string) => string | null;
    /** Always offered (filtered by what is typed). */
    suggestions?: readonly string[];
    /** More suggestions for the typed prefix, e.g. the paths the gateway has cached. */
    suggest?: (typed: string) => Promise<string[]>;
    mode?: 'prefix' | 'contains';
    max?: number;
    /** The accessible name of the input. */
    label: string;
    placeholder?: string;
    describedby?: string;
    /** A name shown next to a suggestion (the entry itself is what is added). */
    names?: Readonly<Record<string, string>>;
    /** Replaces the built-in matching of suggestions: what to offer for the typed text, given the chosen entries. */
    filter?: (typed: string, chosen: readonly string[]) => string[];
  } = $props();

  const source = new SuggestSource((q) => (suggest ? suggest(q) : Promise.resolve([])));
  let text = $state('');
  let fetched = $state<string[]>([]);
  let open = $state(false);
  let active = $state(-1);
  let input = $state<HTMLInputElement>();

  const problems = $derived(entryProblems(value, validate));
  const lines = $derived(problemLines(value, problems));
  const options = $derived(filter ? filter(text, value) : filterSuggestions(mergeSuggestions(suggestions, fetched), value, text, mode));
  const shown = $derived(open && options.length > 0 && value.length < max);

  function ask() {
    if (suggest) source.request(text, (items) => (fetched = items));
  }

  function add(raw: string) {
    const next = addEntries(value, raw, max);
    if (next.length !== value.length) onchange(next);
  }

  /** Whatever is in the input becomes entries (Enter, Tab, leaving the field). */
  function commit() {
    if (text.trim() === '') {
      text = '';
      return;
    }
    add(text);
    text = '';
  }

  function pick(v: string) {
    add(v);
    text = '';
    active = -1;
    ask();
  }

  function typing() {
    const { entries, rest } = commitTyped(text);
    if (entries.length > 0) add(entries.join(' '));
    text = rest;
    open = true;
    active = -1;
    ask();
  }

  function keydown(e: KeyboardEvent) {
    const step = comboKey({ open: shown, active }, options.length, e.key);
    if (step.handled) {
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
      return;
    }
    if (e.key === 'Enter') {
      // An empty input lets Enter submit the form; typed text becomes entries first.
      if (text.trim() !== '') {
        e.preventDefault();
        commit();
        ask();
      }
    } else if (e.key === 'Tab') {
      commit();
    } else if (e.key === 'Backspace' && text === '' && value.length > 0) {
      e.preventDefault();
      onchange(removeLast(value));
    }
  }

  function paste(e: ClipboardEvent) {
    const pasted = e.clipboardData?.getData('text') ?? '';
    // One word pastes into the input like typing; several lines or words become entries.
    if (!/\s|,/.test(pasted.trim())) return;
    e.preventDefault();
    add(`${text} ${pasted}`);
    text = '';
  }
</script>

<div class="relative">
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
  <div
    class="flex min-h-8 w-full cursor-text flex-wrap items-center gap-1 rounded-lg border bg-surface px-1.5 py-1 transition-[border-color,box-shadow] focus-within:border-fg focus-within:shadow-[0_0_0_3px_color-mix(in_srgb,var(--p-fg)_10%,transparent)] {lines.length > 0 ? 'border-bad' : 'border-line-strong hover:border-faint'}"
    onclick={() => input?.focus()}
  >
    {#each value as entry, i (`${i}:${entry}`)}
      <span class="mono inline-flex max-w-full items-center gap-1 rounded-md border py-px pr-0.5 pl-1.5 text-[13px] leading-5 {problems[i] ? 'border-bad bg-bad-soft text-bad' : 'border-line bg-sunken text-fg'}" data-invalid={problems[i] ? 'true' : undefined} title={problems[i] ? `${entry} ${problems[i]}` : undefined}>
        <span class="truncate">{entry}</span>
        <button type="button" class="grid size-4 shrink-0 cursor-pointer place-items-center rounded text-muted hover:bg-hover hover:text-fg" aria-label="Remove {entry}" onclick={(e) => { e.stopPropagation(); onchange(removeAt(value, i)); input?.focus(); }}>
          <svg viewBox="0 0 12 12" class="size-2.5" aria-hidden="true"><path d="M2.5 2.5l7 7m0-7l-7 7" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" fill="none" /></svg>
        </button>
      </span>
    {/each}
    <input
      {id}
      bind:this={input}
      bind:value={text}
      class="mono h-6 min-w-24 flex-1 border-0 bg-transparent px-1 text-[14px] text-fg outline-none placeholder:text-faint"
      role="combobox"
      aria-label={label}
      aria-autocomplete="list"
      aria-haspopup="listbox"
      aria-expanded={shown}
      aria-controls="{id}-list"
      aria-activedescendant={shown && active >= 0 ? `${id}-list-opt-${active}` : undefined}
      aria-invalid={lines.length > 0}
      aria-describedby={describedby}
      autocomplete="off"
      autocapitalize="off"
      spellcheck="false"
      placeholder={value.length === 0 ? placeholder : ''}
      oninput={typing}
      onfocus={() => {
        open = true;
        active = -1;
        ask();
      }}
      onblur={() => {
        open = false;
        active = -1;
        source.cancel();
        commit();
      }}
      onkeydown={keydown}
      onpaste={paste}
    />
  </div>
  {#if shown}<SuggestList id="{id}-list" items={options} {active} onpick={pick} {names} />{/if}
  <span class="sr-only" aria-live="polite">{shown ? `${options.length} suggestion${options.length === 1 ? '' : 's'}` : ''}</span>
</div>
{#if lines.length > 0}
  <div class="mt-1 flex flex-col gap-0.5" role="alert">
    {#each lines as line (line)}<p class="field-error mt-0">{line}</p>{/each}
  </div>
{/if}
