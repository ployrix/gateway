<script lang="ts">
  import { onDestroy } from 'svelte';
  import Field from '../../components/Field.svelte';
  import Modal from '../../components/Modal.svelte';
  import { api } from '../../lib/api';
  import { toast } from '../../lib/dialogs.svelte';
  import { opSign, type ConfigPlan } from '../../lib/domains';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { list, str, type Item } from '../../lib/gwconfig';
  import { Preview } from '../../lib/preview.svelte';
  import { addHint, percentText, rolloutRequest, shares, STEPS } from '../../lib/rollout';
  import { session } from '../../lib/session.svelte';

  // A canary step on one upstream: the server sets target weights for the
  // share (or promotes / aborts), this shows its plan and applies it with
  // the running version. Each step is a version that can be rolled back.
  let { open = $bindable(false), draft, upstream }: { open: boolean; draft: ConfigDraft; upstream: string } = $props();

  const item = $derived(list(draft.saved ?? {}, 'upstreams').find((u) => str(u, 'id') === upstream));
  const targets = $derived((Array.isArray(item?.targets) ? (item.targets as Item[]) : []).map((t) => ({ address: str(t, 'address'), weight: typeof t.weight === 'number' ? t.weight : 1 })));
  const current = $derived(shares(targets));

  let chosen = $state<string[]>([]);
  let added = $state('');
  let step = $state<'set' | 'promote' | 'abort'>('set');
  let percent = $state(5);
  const preview = new Preview<ConfigPlan>(onDestroy);
  const plan = $derived(preview.plan);

  const effective = $derived(step === 'promote' ? 100 : step === 'abort' ? 0 : percent);
  const req = $derived(rolloutRequest(upstream, chosen, added, effective));
  const canaryShare = $derived(current.filter((s) => chosen.includes(s.address)).reduce((a, s) => a + s.percent, 0));

  const toggle = (address: string, on: boolean) => (chosen = on ? [...chosen, address] : chosen.filter((a) => a !== address));

  function ask(e: SubmitEvent) {
    e.preventDefault();
    const r = req;
    void preview.ask(typeof r === 'string' ? r : () => api.rolloutPlan(r));
  }

  function apply() {
    if (typeof req === 'string') return;
    const what = step === 'set' ? `canary ${effective}%` : step === 'promote' ? 'promote canary' : 'abort canary';
    const on = upstream;
    void preview.apply(`${what} on ${on}: ${req.canary.join(', ')}`, draft, (version) => {
      if (!preview.left) open = false;
      toast(`${on}: ${what} applied in version ${version}. If it misbehaves, go back under History and rollback.`);
    });
  }
</script>

<Modal bind:open dirty={preview.touched} dismissable={!preview.applying} title="Canary rollout on {upstream}" description="Sends a share of new requests to canary targets by setting target weights. Nothing changes until you apply.">
  {#if draft.dirty}
    <p class="text-sm text-warn" role="alert">The configuration has unapplied edits. Apply or discard them first: a rollout step is applied to the running version.</p>
  {:else}
    <form class="flex flex-col gap-3.5" onsubmit={ask} oninput={() => preview.changed()} novalidate>
      <fieldset class="flex flex-col gap-1.5">
        <legend class="mb-1 text-sm font-medium">Targets now (tick the canary)</legend>
        {#each current as s (s.address)}
          <label class="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={chosen.includes(s.address)} onchange={(e) => toggle(s.address, e.currentTarget.checked)} />
            <span class="mono">{s.address}</span>
            <span class="text-[13px] text-muted">weight {s.weight} · {percentText(s.percent)}</span>
          </label>
        {/each}
        {#if chosen.length}<p class="text-[13px] text-muted">The ticked targets take {percentText(canaryShare)} now.</p>{/if}
      </fieldset>
      <Field id="ro-add" label="New canary targets (optional)" hint={addHint(session.me?.user.role === 'owner')}>
        <input id="ro-add" class="input mono" bind:value={added} autocomplete="off" spellcheck="false" autocapitalize="off" />
      </Field>
      <fieldset class="flex flex-col gap-1.5">
        <legend class="mb-1 text-sm font-medium">Step</legend>
        <label class="flex items-center gap-2 text-sm"><input type="radio" bind:group={step} value="set" /> Give the canary a share</label>
        {#if step === 'set'}
          <div class="ml-6 flex flex-wrap items-center gap-2">
            {#each STEPS as p (p)}<button type="button" class="btn btn-sm {percent === p ? 'btn-primary' : ''}" onclick={() => { percent = p; preview.changed(); }}>{p}%</button>{/each}
            <label class="flex items-center gap-1 text-sm">or <input class="input mono w-20" type="number" min="1" max="99" bind:value={percent} aria-label="Canary share in percent" />%</label>
          </div>
        {/if}
        <label class="flex items-center gap-2 text-sm"><input type="radio" bind:group={step} value="promote" /> Promote: only the canary targets stay</label>
        <label class="flex items-center gap-2 text-sm"><input type="radio" bind:group={step} value="abort" /> Abort: the canary targets leave</label>
      </fieldset>
      {#if preview.problem}<p class="text-sm text-bad" role="alert">{preview.problem}</p>{/if}
      {#if plan}
        <div class="rounded-[10px] border border-line bg-sunken p-3 text-sm" aria-label="Plan">
          <ul class="mb-2 list-disc pl-5">{#each plan.notes as n, i (i)}<li>{n}</li>{/each}</ul>
          <ul class="mono text-xs text-muted">{#each plan.changes.slice(0, 50) as c, i (i)}<li>{opSign[c.op] ?? '~'} {c.path}</li>{/each}</ul>
        </div>
      {/if}
      <div class="flex justify-end gap-2">
        <button type="button" class="btn" disabled={preview.applying} onclick={() => (open = false)}>Cancel</button>
        <button type="submit" class="btn" aria-disabled={preview.busy}>Preview</button>
        <button type="button" class="btn btn-primary" aria-disabled={!preview.ready} onclick={apply}>Apply</button>
      </div>
    </form>
  {/if}
</Modal>
