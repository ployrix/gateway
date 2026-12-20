<script lang="ts">
  import { untrack } from 'svelte';
  import ErrorBanner from '../../components/ErrorBanner.svelte';
  import Field from '../../components/Field.svelte';
  import Icon from '../../components/Icon.svelte';
  import Modal from '../../components/Modal.svelte';
  import { confirmAction, toast } from '../../lib/dialogs.svelte';
  import {
    COLLECTIONS, DEFAULT_THRESHOLD, FAIL_CLOSED_TEXT, FAIL_OPEN_TEXT, MAX_COMMENT, MAX_EXCLUSIONS, MODES, PROFILES, emptyExclusion, eventsQuery, formToPolicy, hasProblems,
    policyServerErrors, policyToForm, problemsText, ruleSuggestions, validatePolicy,
    type PolicyForm, type PolicyRoute, type WafEvent, type WafFailMode,
  } from '../../lib/waf';
  import type { WafStore } from '../../lib/waf.svelte';

  let { open = $bindable(false), store, route, canWrite, endpointFailMode }: { open: boolean; store: WafStore; route: PolicyRoute | null; canWrite: boolean; endpointFailMode: WafFailMode } = $props();

  let f = $state<PolicyForm>(policyToForm(null));
  let opened = $state('');
  let tried = $state(false);
  let server = $state<Record<string, string>>({});
  let formError = $state('');
  let busy = $state(false);
  let recent = $state.raw<WafEvent[]>([]);
  const uid = $props.id();

  // Each time the dialog opens: the form from the stored policy, and the rules that fired
  // lately on this route as suggestions for exclusions.
  $effect(() => {
    if (!open || !route) return;
    const r = route;
    untrack(() => {
      f = policyToForm(r.policy);
      opened = JSON.stringify(f);
      tried = false;
      server = {};
      formError = '';
      recent = [];
      store.deps.events(eventsQuery(r.route, 200)).then((res) => (recent = res.events), () => (recent = []));
    });
  });

  const errors = $derived(validatePolicy(f));
  const shown = $derived<Record<string, string>>({ ...(tried ? errors : {}), ...server });
  const err = (k: string) => shown[k] ?? '';
  const dirty = $derived(open && JSON.stringify(f) !== opened);
  const suggestions = $derived(ruleSuggestions(recent));
  const paranoia = $derived(Number.parseInt(f.paranoia, 10) || 1);
  const effectiveFail = $derived<WafFailMode>(f.fail_mode || endpointFailMode);
  const modeText = $derived(MODES.find((m) => m.id === f.mode)?.text ?? '');

  function clear(key: string) {
    if (server[key]) {
      const { [key]: _gone, ...rest } = server;
      server = rest;
    }
  }
  function addExclusion() {
    f.exclusions.push(emptyExclusion());
  }
  function removeExclusion(i: number) {
    f.exclusions.splice(i, 1);
    server = {};
  }

  async function save(e: SubmitEvent) {
    e.preventDefault();
    if (!route) return;
    tried = true;
    server = {};
    formError = '';
    if (hasProblems(errors)) return;
    busy = true;
    const r = await store.savePolicy(route.route, formToPolicy(f));
    busy = false;
    if (r.ok) {
      open = false;
      toast(`WAF policy of ${route.route} saved as configuration version ${r.value}.`);
    } else if (r.failure.kind === 'invalid') {
      const { errors: fe, rest } = policyServerErrors(r.failure.message);
      server = fe;
      formError = rest.length ? `The gateway refused the configuration: ${problemsText(rest)}` : hasProblems(fe) ? '' : r.failure.message;
    } else if (r.failure.kind === 'error') formError = r.failure.message;
    else open = false;
  }

  async function remove() {
    if (!route?.policy) return;
    if (!(await confirmAction({ title: `Remove the WAF policy of ${route.route}?`, message: 'Requests to this route then go straight to the application, without inspection. The exclusions of the policy are removed with it.', confirmLabel: 'Remove policy', danger: true }))) return;
    busy = true;
    const r = await store.savePolicy(route.route, null);
    busy = false;
    if (r.ok) {
      open = false;
      toast(`WAF policy of ${route.route} removed.`);
    } else if (r.failure.kind === 'invalid' || r.failure.kind === 'error') formError = r.failure.message;
    else open = false;
  }
</script>

<Modal bind:open dirty={canWrite && dirty} size="lg" title={route ? `${canWrite ? (route.policy ? 'Edit' : 'Protect') : 'WAF policy of'} ${route.route}` : 'WAF policy'}
  description={canWrite ? 'Saved as a new configuration version right away, then loaded into the WAF.' : 'Read-only: changing the WAF needs the settings permission (owners and administrators).'}>
  {#if route}
    <form class="flex flex-col gap-4" onsubmit={save} novalidate>
      <p class="text-[13px] text-muted">
        {route.hosts.length ? route.hosts.join(', ') : 'any host'}{route.path_prefix ? ` ${route.path_prefix}` : ''}{route.upstream ? ` → ${route.upstream}` : ''}
      </p>
      <fieldset class="m-0 flex min-w-0 flex-col gap-4 border-0 p-0" disabled={!canWrite}>
        <fieldset class="m-0 min-w-0 border-0 p-0">
          <legend class="label">Mode</legend>
          <div class="grid gap-2 sm:grid-cols-3" role="radiogroup" aria-label="WAF mode">
            {#each MODES as m (m.id)}
              <label class="flex cursor-pointer items-center gap-2 rounded-[10px] border px-3 py-2 text-[14px] shadow-xs has-[:checked]:border-accent has-[:checked]:bg-accent-soft {f.mode === m.id ? 'border-accent' : 'border-line'}">
                <input type="radio" name="{uid}-mode" value={m.id} bind:group={f.mode} /><span class="font-medium">{m.label}</span>
              </label>
            {/each}
          </div>
          <p class="mt-1.5 text-xs text-muted">{modeText}</p>
        </fieldset>

        {#if f.mode === 'block'}
          <div class="flex items-start gap-2 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="note">
            <Icon name="alert" class="mt-0.5 size-4 shrink-0 text-warn" />
            <span><strong>{effectiveFail === 'closed' ? 'This route fails closed.' : 'This route fails open.'}</strong> {effectiveFail === 'closed' ? 'While the WAF is down every request is answered 503; nothing reaches the application uninspected.' : 'While the WAF is down requests go straight to the application without inspection.'}
              {f.fail_mode ? '' : ` (From the endpoint's default.)`} Try detect mode first to see what would be blocked.</span>
          </div>
        {/if}

        <div class="grid gap-3.5 sm:grid-cols-3">
          <Field id="{uid}-par" label="Paranoia level" error={err('paranoia')} hint="1 to 4. Higher finds more and raises false positives.">
            <select id="{uid}-par" class="input" bind:value={f.paranoia} onchange={() => clear('paranoia')} aria-invalid={!!shown.paranoia}>
              {#each [1, 2, 3, 4] as n (n)}<option value={String(n)}>{n}</option>{/each}
            </select>
          </Field>
          <Field id="{uid}-dpar" label="Detection paranoia" error={err('detection_paranoia')} hint="Higher levels are only logged.">
            <select id="{uid}-dpar" class="input" bind:value={f.detection_paranoia} onchange={() => clear('detection_paranoia')} aria-invalid={!!shown.detection_paranoia}>
              <option value="">Same as blocking</option>
              {#each [1, 2, 3, 4].filter((n) => n >= paranoia) as n (n)}<option value={String(n)}>{n}</option>{/each}
            </select>
          </Field>
          <Field id="{uid}-thr" label="Inbound threshold" error={err('inbound_threshold')} hint="1 to 100; CRS default {DEFAULT_THRESHOLD}. Lower blocks sooner.">
            <input id="{uid}-thr" class="input mono" inputmode="numeric" bind:value={f.inbound_threshold} oninput={() => clear('inbound_threshold')} autocomplete="off" aria-invalid={!!shown.inbound_threshold} />
          </Field>
        </div>

        <div class="grid gap-3.5 sm:grid-cols-2">
          <Field id="{uid}-prof" label="Application profile" hint="WordPress adds the CRS exclusions WordPress needs.">
            <select id="{uid}-prof" class="input" bind:value={f.profile}>
              {#each PROFILES as p (p.id)}<option value={p.id}>{p.label}</option>{/each}
            </select>
          </Field>
          <Field id="{uid}-fail" label="When the WAF is down" error={err('fail_mode')}
            hint={f.mode === 'block' ? (effectiveFail === 'closed' ? FAIL_CLOSED_TEXT : FAIL_OPEN_TEXT) : 'Only blocking routes can fail closed; detection always fails open.'}>
            <select id="{uid}-fail" class="input" bind:value={f.fail_mode} disabled={f.mode !== 'block'} onchange={() => clear('fail_mode')} aria-invalid={!!shown.fail_mode}>
              <option value="">Endpoint default ({endpointFailMode === 'closed' ? 'fail closed' : 'fail open'})</option>
              <option value="closed">Fail closed (503)</option>
              <option value="open">Fail open (uninspected)</option>
            </select>
          </Field>
        </div>

        <fieldset class="m-0 min-w-0 border-0 p-0">
          <legend class="label">Exclusions</legend>
          <p class="mb-2 text-xs text-muted">
            Stop one rule from matching, for the whole route or under a path, optionally only for one variable. Use them for false positives, not to weaken protection.
            {suggestions.length ? 'Rules that fired on this route lately are offered while you type a rule id.' : `There is no rule list in the API: use a rule id from the Events page, a CRS id of six digits such as 942100.`}
          </p>
          <datalist id="{uid}-rules">
            {#each suggestions as s (s.id)}<option value={String(s.id)}>{s.message || 'rule'}{s.hits > 1 ? ` (${s.hits} hits)` : ''}</option>{/each}
          </datalist>
          {#if f.exclusions.length === 0}
            <p class="rounded-lg border border-dashed border-line px-3 py-3 text-center text-muted">No exclusions.</p>
          {/if}
          <ul class="flex flex-col gap-3">
            {#each f.exclusions as x, i (i)}
              <li class="rounded-lg border border-line p-3">
                <div class="grid gap-3 sm:grid-cols-[11rem_minmax(0,1fr)]">
                  <Field id="{uid}-x{i}-rule" label="Rule id" error={err(`exclusions.${i}.rule_id`)}>
                    <input id="{uid}-x{i}-rule" class="input mono" inputmode="numeric" list="{uid}-rules" bind:value={x.rule_id} oninput={() => clear(`exclusions.${i}.rule_id`)} placeholder="942100" autocomplete="off" aria-invalid={!!shown[`exclusions.${i}.rule_id`]} />
                  </Field>
                  <Field id="{uid}-x{i}-path" label="Path prefix" error={err(`exclusions.${i}.path_prefix`)} hint="Empty: the whole route. The path the application receives.">
                    <input id="{uid}-x{i}-path" class="input mono" bind:value={x.path_prefix} oninput={() => clear(`exclusions.${i}.path_prefix`)} placeholder="/wp-admin" autocomplete="off" spellcheck="false" aria-invalid={!!shown[`exclusions.${i}.path_prefix`]} />
                  </Field>
                  <Field id="{uid}-x{i}-col" label="Applies to">
                    <select id="{uid}-x{i}-col" class="input" bind:value={x.collection}>
                      <option value="">The whole rule</option>
                      {#each COLLECTIONS as c (c.id)}<option value={c.id}>{c.label}</option>{/each}
                    </select>
                  </Field>
                  <Field id="{uid}-x{i}-name" label="Variable name" error={err(`exclusions.${i}.name`)} hint={x.collection === 'request_headers' ? 'Header names are lowercased.' : ''}>
                    <input id="{uid}-x{i}-name" class="input mono" bind:value={x.name} oninput={() => clear(`exclusions.${i}.name`)} disabled={!x.collection} placeholder={x.collection ? 'e.g. comment' : 'choose a variable first'} autocomplete="off" spellcheck="false" aria-invalid={!!shown[`exclusions.${i}.name`]} />
                  </Field>
                </div>
                <div class="mt-3 flex items-end gap-3">
                  <div class="min-w-0 flex-1">
                    <Field id="{uid}-x{i}-c" label="Why" error={err(`exclusions.${i}.comment`)} hint="For people; at most {MAX_COMMENT} characters.">
                      <input id="{uid}-x{i}-c" class="input" bind:value={x.comment} oninput={() => clear(`exclusions.${i}.comment`)} autocomplete="off" aria-invalid={!!shown[`exclusions.${i}.comment`]} />
                    </Field>
                  </div>
                  {#if canWrite}<button type="button" class="btn btn-sm btn-danger mb-0.5" onclick={() => removeExclusion(i)}><Icon name="trash" class="size-3.5" />Remove</button>{/if}
                </div>
              </li>
            {/each}
          </ul>
          {#if err('exclusions')}<p class="field-error">{err('exclusions')}</p>{/if}
          {#if canWrite}
            <button type="button" class="btn btn-sm mt-3" onclick={addExclusion} disabled={f.exclusions.length >= MAX_EXCLUSIONS}><Icon name="plus" class="size-3.5" />Add exclusion</button>
          {/if}
        </fieldset>
      </fieldset>
      <ErrorBanner message={formError} />
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div>{#if canWrite && route.policy}<button type="button" class="btn btn-danger" onclick={remove} disabled={busy}>Remove policy</button>{/if}</div>
        <div class="flex gap-2">
          <button type="button" class="btn" onclick={() => (open = false)} disabled={busy}>{canWrite ? 'Cancel' : 'Close'}</button>
          {#if canWrite}<button type="submit" class="btn btn-primary" disabled={busy}>{busy ? 'Saving…' : 'Save policy'}</button>{/if}
        </div>
      </div>
    </form>
  {/if}
</Modal>
