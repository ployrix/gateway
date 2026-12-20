<script lang="ts">
  import { api, errorMessage } from '../../lib/api';
  import type { Item } from '../../lib/gwconfig';
  import { accessOrder, LABELS, move, PHASES, present, type PipelineCheck } from '../../lib/pipeline';

  // The route's middleware order and switches. Only the access checks move: authentication,
  // authorization, the WAF, the cache and the upstream keep the gateway's fixed order, so no
  // arrangement here can let a request past them. The preview is the gateway's own answer.
  let {
    middlewares,
    route,
    order = $bindable(),
    disabled = $bindable(),
  }: { middlewares: Item | undefined; route: Item; order: string[]; disabled: string[] } = $props();

  const set = $derived(present(middlewares));
  const steps = $derived(accessOrder(middlewares, order, disabled));

  function reorder(from: number, to: number) {
    order = move(steps, from, to);
  }

  function toggle(k: string, on: boolean) {
    disabled = on ? disabled.filter((d) => d !== k) : [...disabled.filter((d) => d !== k), k];
  }

  let dragged = $state<number | null>(null);
  function drop(e: DragEvent, to: number) {
    e.preventDefault();
    if (dragged !== null) reorder(dragged, to);
    dragged = null;
  }
  function keys(e: KeyboardEvent, i: number) {
    if (!e.altKey) return;
    if (e.key === 'ArrowUp' && i > 0) {
      e.preventDefault();
      reorder(i, i - 1);
    } else if (e.key === 'ArrowDown' && i < steps.length - 1) {
      e.preventDefault();
      reorder(i, i + 1);
    }
  }

  // The preview, asked again a moment after the route stops changing; a late answer for an older
  // route is dropped.
  let check = $state<PipelineCheck | null>(null);
  let failed = $state('');
  let asked = 0;
  $effect(() => {
    const body = JSON.stringify(route);
    const n = ++asked;
    const t = setTimeout(() => {
      api
        .configPipeline(JSON.parse(body))
        .then((r) => {
          if (n !== asked) return;
          check = r;
          failed = '';
        })
        .catch((e) => {
          if (n === asked) failed = errorMessage(e);
        });
    }, 250);
    return () => clearTimeout(t);
  });

  const phases = $derived.by(() => {
    const out: { phase: string; steps: { step: string; disabled: boolean }[] }[] = [];
    for (const s of check?.pipeline ?? []) {
      const last = out.at(-1);
      const entry = { step: s.step, disabled: !!s.disabled };
      if (last?.phase === s.phase) last.steps.push(entry);
      else out.push({ phase: s.phase, steps: [entry] });
    }
    return out;
  });
</script>

<section aria-labelledby="pl-access" class="flex flex-col gap-2">
  <div>
    <h3 id="pl-access" class="text-[14px] font-semibold">Access checks</h3>
    <p class="text-xs text-muted">They run first and each one lets the request on or answers it (403, 429, a redirect). Drag to reorder, use the arrows, or focus a handle and press Alt+↑ / Alt+↓.</p>
  </div>
  {#if steps.length < 2}
    <p class="text-sm text-muted">{steps.length ? 'One access check: nothing to order.' : 'No access check is set (Middlewares tab).'}</p>
  {:else}
    <ol class="flex flex-col gap-1" aria-label="Access checks in the order they run">
      {#each steps as s, i (s)}
        <li
          class="flex items-center gap-2 rounded-md border border-line bg-sunken px-2.5 py-1.5 {dragged === i ? 'opacity-50' : ''}"
          draggable="true"
          ondragstart={() => (dragged = i)}
          ondragend={() => (dragged = null)}
          ondragover={(e) => e.preventDefault()}
          ondrop={(e) => drop(e, i)}
        >
          <span class="w-4 text-right text-xs text-faint mono" aria-hidden="true">{i + 1}</span>
          <button type="button" class="cursor-grab rounded px-0.5 text-faint hover:text-fg" onkeydown={(e) => keys(e, i)} aria-label="{LABELS[s]}, position {i + 1} of {steps.length}. Alt+Up or Alt+Down moves it." aria-keyshortcuts="Alt+ArrowUp Alt+ArrowDown">⠿</button>
          <span class="min-w-0 flex-1 text-sm">{LABELS[s]} <span class="mono text-xs text-muted">{s}</span></span>
          <button type="button" class="btn btn-sm" onclick={() => reorder(i, i - 1)} disabled={i === 0} aria-label="Move {LABELS[s]} up">↑</button>
          <button type="button" class="btn btn-sm" onclick={() => reorder(i, i + 1)} disabled={i === steps.length - 1} aria-label="Move {LABELS[s]} down">↓</button>
        </li>
      {/each}
    </ol>
  {/if}
</section>

<section aria-labelledby="pl-switch" class="flex flex-col gap-2">
  <div>
    <h3 id="pl-switch" class="text-[14px] font-semibold">On or off</h3>
    <p class="text-xs text-muted">A middleware switched off stays in the configuration with its settings and does not run.</p>
  </div>
  {#if set.length === 0}
    <p class="text-sm text-muted">This route has no middleware.</p>
  {:else}
    <ul class="grid gap-x-4 gap-y-1 sm:grid-cols-2">
      {#each set as k (k)}
        <li>
          <label class="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={!disabled.includes(k)} onchange={(e) => toggle(k, e.currentTarget.checked)} />
            <span class={disabled.includes(k) ? 'text-muted line-through' : ''}>{LABELS[k]}</span>
          </label>
        </li>
      {/each}
    </ul>
  {/if}
</section>

<section aria-labelledby="pl-preview" class="flex flex-col gap-2">
  <h3 id="pl-preview" class="text-[14px] font-semibold">What the gateway runs</h3>
  {#if failed}
    <p class="text-sm text-bad" role="alert">Could not read the order: {failed}</p>
  {:else if !check}
    <p class="text-sm text-muted">Reading the order…</p>
  {:else}
    {#each check.errors as e, i (i)}<p class="text-sm text-bad" role="alert">{e.path ? `${e.path}: ` : ''}{e.message}</p>{/each}
    {#each check.warnings as w, i (i)}<p class="text-sm text-warn">{w.message}</p>{/each}
    <ol class="flex flex-col gap-1 text-sm" aria-label="Execution order">
      {#each phases as p (p.phase)}
        <li class="grid grid-cols-[7.5rem_1fr] gap-2">
          <span class="text-xs text-muted uppercase">{PHASES[p.phase] ?? p.phase}</span>
          <span class="flex flex-wrap gap-1">
            {#each p.steps as s (s.step)}
              <span class="rounded border border-line px-1.5 py-px text-xs {s.disabled ? 'text-faint line-through' : ''}" title={s.disabled ? 'switched off' : s.step}>{LABELS[s.step] ?? s.step}</span>
            {/each}
          </span>
        </li>
      {/each}
    </ol>
  {/if}
</section>
