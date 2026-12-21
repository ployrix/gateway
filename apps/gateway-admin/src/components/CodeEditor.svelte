<script lang="ts">
  import { complete, type Completion, type Schema } from '../lib/completion';
  import { onBackspace, onEnter, onTab, onType, lineCol, type Edit } from '../lib/editing';
  import { highlightHtml, highlightJson } from '../lib/highlight';

  let {
    id,
    value = $bindable(''),
    schema = null,
    language = 'json',
    readonly = false,
    invalid = false,
    problemLine = null,
    describedby = undefined,
    label = undefined,
    class: klass = 'h-80',
  }: {
    id: string;
    value?: string;
    /** JSON Schema of the document; without it there are no suggestions. */
    schema?: Schema | null;
    /** HTML: highlighting only, no auto-closed brackets or quotes. */
    language?: 'json' | 'html';
    readonly?: boolean;
    invalid?: boolean;
    /** 1-based line to mark as the one with a problem. */
    problemLine?: number | null;
    describedby?: string;
    label?: string;
    class?: string;
  } = $props();

  const lines = $derived(language === 'html' ? highlightHtml(value) : highlightJson(value));
  const LINE = 20;
  const PAD_Y = 8;
  const PAD_X = 12;

  let ta = $state<HTMLTextAreaElement>();
  let box = $state<HTMLElement>();
  let gutter = $state<HTMLElement>();
  let probe = $state<HTMLElement>();
  let popEl = $state<HTMLElement>();
  // Tab indents, so Escape releases the key for keyboard users.
  let tabLeaves = $state(false);
  let lastDoc: unknown = null;
  let applying = false;

  interface Pop {
    from: number;
    to: number;
    items: Completion[];
    active: number;
  }
  let pop = $state<Pop | null>(null);
  const activeItem = $derived(pop ? pop.items[pop.active] : undefined);

  function insertText(el: HTMLTextAreaElement, text: string) {
    // execCommand keeps the browser's undo history; setRangeText is the fallback.
    const ok = text === '' ? document.execCommand('delete') : document.execCommand('insertText', false, text);
    if (!ok) {
      el.setRangeText(text, el.selectionStart, el.selectionEnd, 'end');
      el.dispatchEvent(new Event('input', { bubbles: true }));
    }
  }
  function apply(el: HTMLTextAreaElement, e: Edit) {
    applying = true;
    try {
      el.setSelectionRange(e.from, e.to);
      insertText(el, e.insert);
      el.setSelectionRange(e.selStart, e.selEnd);
    } finally {
      applying = false;
    }
  }

  function refresh(explicit: boolean) {
    const el = ta;
    if (!el || !schema || readonly) return void (pop = null);
    try {
      lastDoc = JSON.parse(el.value);
    } catch {
      // keep the last document that parsed: names defined elsewhere still complete
    }
    const r = complete({ text: el.value, offset: el.selectionStart, schema, doc: lastDoc });
    if (r.items.length === 0 || (!explicit && r.to === r.from)) return void (pop = null);
    pop = { from: r.from, to: r.to, items: r.items, active: 0 };
    place(r.from);
  }

  function place(offset: number) {
    const el = ta;
    if (!el) return;
    const { line, column } = lineCol(el.value, offset);
    const cw = (probe?.getBoundingClientRect().width ?? 80) / 10;
    queueMicrotask(() => {
      if (!popEl || !box) return;
      const gw = gutter?.offsetWidth ?? 0;
      const scroller = box.querySelector<HTMLElement>('.code');
      const left = gw + PAD_X + (column - 1) * cw - (scroller?.scrollLeft ?? 0);
      const top = PAD_Y + line * LINE - (scroller?.scrollTop ?? 0);
      const maxLeft = Math.max(0, box.clientWidth - popEl.offsetWidth - 4);
      const maxTop = box.clientHeight - popEl.offsetHeight - 4;
      popEl.style.left = `${Math.max(0, Math.min(left, maxLeft))}px`;
      // Above the line when there is no room below.
      popEl.style.top = `${top + popEl.offsetHeight > box.clientHeight && top - LINE - popEl.offsetHeight > 0 ? top - LINE - popEl.offsetHeight : Math.max(0, Math.min(top, maxTop))}px`;
    });
  }

  function accept(item: Completion | undefined) {
    const el = ta;
    if (!el || !pop || !item) return;
    const from = pop.from;
    const to = pop.to;
    pop = null;
    apply(el, { from, to, insert: item.insert, selStart: from + item.cursor, selEnd: from + item.cursor });
  }

  function move(delta: number) {
    if (!pop) return;
    const n = pop.items.length;
    pop.active = (pop.active + delta + n) % n;
    queueMicrotask(() => popEl?.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: 'nearest' }));
  }

  function keydown(e: KeyboardEvent) {
    const el = e.currentTarget as HTMLTextAreaElement;
    if (readonly || e.isComposing) return;
    if ((e.ctrlKey || e.altKey) && e.code === 'Space') {
      e.preventDefault();
      refresh(true);
      return;
    }
    if (pop) {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        move(e.key === 'ArrowDown' ? 1 : -1);
        return;
      }
      if ((e.key === 'Enter' || e.key === 'Tab') && !e.shiftKey && !e.ctrlKey && !e.metaKey && !e.altKey) {
        e.preventDefault();
        accept(activeItem);
        return;
      }
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        pop = null;
        return;
      }
    }
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    const { selectionStart: from, selectionEnd: to, value: text } = el;
    let edit: Edit | null = null;
    if (e.key === 'Escape') {
      tabLeaves = true;
      return;
    } else if (e.key === 'Enter' && !e.shiftKey) edit = onEnter(text, from, to);
    else if (e.key === 'Tab') {
      if (tabLeaves) return;
      edit = onTab(text, from, to, e.shiftKey);
    } else if (e.key === 'Backspace') edit = onBackspace(text, from, to);
    else if (e.key.length === 1 && language === 'json') edit = onType(text, from, to, e.key);
    if (edit) {
      e.preventDefault();
      apply(el, edit);
      // A new string starts: offer the keys or values that fit.
      if (e.key === '"') refresh(false);
    }
  }

  function input(e: Event) {
    if (applying) return;
    const type = (e as InputEvent).inputType ?? '';
    if (pop || type.startsWith('insert')) refresh(false);
  }

  /** Puts the caret on a 1-based line and column and scrolls it into view. */
  export function reveal(line: number, column = 1) {
    const el = ta;
    if (!el) return;
    let at = 0;
    for (let n = 1; n < line; n++) {
      const next = el.value.indexOf('\n', at);
      if (next === -1) break;
      at = next + 1;
    }
    const pos = Math.min(el.value.length, at + Math.max(0, column - 1));
    el.focus();
    el.setSelectionRange(pos, pos);
    const scroller = box?.querySelector<HTMLElement>('.code');
    if (scroller) scroller.scrollTop = Math.max(0, PAD_Y + (line - 3) * LINE);
  }
</script>

<div class="relative" bind:this={box}>
  <div class={['code', klass, readonly && 'code-readonly']} data-invalid={invalid || undefined} onscroll={() => (pop = null)}>
    <div class="code-inner">
      <div class="code-gutter" aria-hidden="true" bind:this={gutter}>
        {#each lines as _, i (i)}<span class={{ 'gut-bad': problemLine === i + 1 }}>{i + 1}</span>{/each}
      </div>
      <div class="code-body">
        <pre aria-hidden="true">{#each lines as line, i (i)}<div class={{ 'line-bad': problemLine === i + 1 }}>{#each line as tok, j (j)}{#if tok.c}<span class="tk-{tok.c}">{tok.t}</span>{:else}{tok.t}{/if}{/each}</div>{/each}</pre>
        <textarea
          {id}
          bind:this={ta}
          bind:value
          {readonly}
          wrap="off"
          spellcheck="false"
          autocomplete="off"
          autocapitalize="off"
          role="combobox"
          aria-label={label}
          aria-invalid={invalid}
          aria-describedby={describedby}
          aria-autocomplete="list"
          aria-haspopup="listbox"
          aria-expanded={pop !== null}
          aria-controls="{id}-list"
          aria-activedescendant={pop ? `${id}-opt-${pop.active}` : undefined}
          onkeydown={keydown}
          oninput={input}
          onclick={() => (pop = null)}
          onblur={() => {
            tabLeaves = false;
            pop = null;
          }}
        ></textarea>
      </div>
    </div>
  </div>
  {#if pop}
    <ul class="code-pop" role="listbox" id="{id}-list" aria-label="Suggestions" bind:this={popEl}>
      {#each pop.items as item, i (item.insert + i)}
        <!-- the textarea keeps focus; options are chosen with the pointer here and the keys there -->
        <li role="option" id="{id}-opt-{i}" aria-selected={i === pop.active} onmousedown={(e) => { e.preventDefault(); accept(item); }}>
          <span class="min-w-0 flex-1 truncate font-mono text-[13px]">{item.label}</span>
          {#if item.detail}<span class="shrink-0 text-[12px] text-faint">{item.detail}</span>{/if}
        </li>
      {/each}
      {#if activeItem?.doc}<li role="presentation" class="mt-1 border-t border-line px-2 pt-1.5 pb-1 text-[13px] leading-snug whitespace-normal text-muted">{activeItem.doc}</li>{/if}
    </ul>
  {/if}
  <span class="sr-only" aria-live="polite">{pop ? `${pop.items.length} suggestion${pop.items.length === 1 ? '' : 's'}` : ''}</span>
  <span bind:this={probe} class="pointer-events-none invisible absolute font-mono text-[13.5px]" aria-hidden="true">0000000000</span>
</div>
