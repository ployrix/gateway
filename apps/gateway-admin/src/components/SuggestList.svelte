<script lang="ts">
  // The listbox of a combobox. The input keeps the focus (aria-activedescendant); options are
  // chosen with the pointer here and with the keys there, so a press must not blur the input.
  let { id, items, active, onpick, label = 'Suggestions', names }: { id: string; items: string[]; active: number; onpick: (item: string) => void; label?: string; names?: Readonly<Record<string, string>> } = $props();
</script>

<ul {id} role="listbox" aria-label={label} class="absolute top-full right-0 left-0 z-40 mt-1 max-h-56 overflow-auto rounded-xl border border-line bg-raised p-1 text-left text-[13.5px] shadow-pop">
  {#each items as item, i (item)}
    <li
      role="option"
      id="{id}-opt-{i}"
      aria-selected={i === active}
      class="cursor-pointer truncate rounded-md px-2 py-1 font-mono text-fg {i === active ? 'bg-hover' : 'hover:bg-hover'}"
      onmousedown={(e) => {
        e.preventDefault();
        onpick(item);
      }}
    >
      {item}{#if names?.[item]}<span class="ml-2 font-sans text-muted">{names[item]}</span>{/if}
    </li>
  {/each}
</ul>
