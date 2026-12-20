<script lang="ts">
  import Field from '../../components/Field.svelte';
  import Modal from '../../components/Modal.svelte';
  import { api, errorMessage } from '../../lib/api';
  import { toast } from '../../lib/dialogs.svelte';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { list, str } from '../../lib/gwconfig';
  import { nameProblem, parseMiddlewares, pick, routeFields, type MiddlewareSet, type SetField } from '../../lib/middlewareSets';

  // New or edited set. A new set starts from a route: choose which of its shareable middlewares
  // to keep; the JSON below can then be adjusted. The server checks the set with the gateway's rules.
  let {
    open = $bindable(false),
    draft,
    fields,
    set,
    onsaved,
  }: { open: boolean; draft: ConfigDraft; fields: SetField[]; set: MiddlewareSet | null; onsaved: () => void } = $props();

  const routes = $derived(list(draft.saved ?? {}, 'routes'));
  // The dialog is mounted only while open (see SetsTab), so these start from the set each time.
  const initial = (() => {
    const s = set;
    return { name: s?.name ?? '', description: s?.description ?? '', text: s ? JSON.stringify(s.middlewares, null, 2) : '' };
  })();
  let name = $state(initial.name);
  let description = $state(initial.description);
  let source = $state('');
  let chosen = $state<string[]>([]);
  let text = $state(initial.text);
  let tried = $state(false);
  let problem = $state('');
  // The server's answer is about what was sent: hidden once the form changes.
  let problemFor = $state('');
  let busy = $state(false);
  const opened = JSON.stringify([initial.name, initial.description, initial.text]);

  const sourceRoute = $derived(routes.find((r) => str(r, 'id') === source));
  const offered = $derived(routeFields(sourceRoute, fields));
  const nameError = $derived(set ? null : nameProblem(name));
  const parsed = $derived(parseMiddlewares(text));
  const current = $derived(JSON.stringify([name, description, text]));
  const dirty = $derived(current !== opened);
  const shownProblem = $derived(problem && problemFor === current ? problem : '');

  function pickRoute() {
    chosen = offered.map((f) => f.field);
    text = JSON.stringify(pick(sourceRoute, chosen), null, 2);
  }
  function toggle(field: string, on: boolean) {
    chosen = on ? [...chosen, field] : chosen.filter((f) => f !== field);
    text = JSON.stringify(pick(sourceRoute, chosen), null, 2);
  }

  async function save(e: SubmitEvent) {
    e.preventDefault();
    tried = true;
    if (nameError || typeof parsed === 'string') return;
    busy = true;
    problem = '';
    try {
      const saved = await api.middlewareSetSave(set?.name ?? name, description, parsed);
      open = false;
      toast(`Set ${saved.name} saved. Routes that carry an earlier version keep it until you apply the set again.`);
      onsaved();
    } catch (err) {
      problem = errorMessage(err);
      problemFor = current;
    } finally {
      busy = false;
    }
  }
</script>

<Modal bind:open {dirty} title={set ? `Edit set ${set.name}` : 'New middleware set'} description="Saved in the panel. Nothing reaches the gateway until you apply the set to routes.">
  <form class="flex flex-col gap-3.5" onsubmit={save} novalidate>
    {#if !set}
      <Field id="set-name" label="Name" error={tried ? (nameError ?? '') : ''} hint="For example strict-headers."><input id="set-name" class="input mono" bind:value={name} autocomplete="off" spellcheck="false" autocapitalize="off" aria-invalid={tried && !!nameError} /></Field>
    {/if}
    <Field id="set-desc" label="Description (optional)"><input id="set-desc" class="input" bind:value={description} maxlength="500" autocomplete="off" /></Field>
    <Field id="set-source" label="Start from a route" hint="Copies the chosen middlewares of a route you already set up.">
      <select id="set-source" class="input mono" bind:value={source} onchange={pickRoute}>
        <option value="">—</option>
        {#each routes as r (str(r, 'id'))}<option value={str(r, 'id')}>{str(r, 'id')}</option>{/each}
      </select>
    </Field>
    {#if source}
      {#if offered.length === 0}
        <p class="text-sm text-muted">Route {source} has no middlewares a set can carry.</p>
      {:else}
        <fieldset class="flex flex-col gap-1.5">
          <legend class="mb-1 text-sm font-medium">Middlewares to keep</legend>
          {#each offered as f (f.field)}
            <label class="flex items-center gap-2 text-sm"><input type="checkbox" checked={chosen.includes(f.field)} onchange={(e) => toggle(f.field, e.currentTarget.checked)} /> {f.label}</label>
          {/each}
        </fieldset>
      {/if}
    {/if}
    <Field id="set-json" label="Middlewares (JSON)" error={tried && typeof parsed === 'string' ? parsed : ''} hint="The route middlewares fields, as in the configuration document. Credentials and redirects are not allowed.">
      <textarea id="set-json" class="input mono h-48" bind:value={text} spellcheck="false" autocapitalize="off" aria-invalid={tried && typeof parsed === 'string'}></textarea>
    </Field>
    {#if shownProblem}<p class="text-sm text-bad" role="alert">{shownProblem}</p>{/if}
    <div class="flex justify-end gap-2">
      <button type="button" class="btn" onclick={() => (open = false)}>Cancel</button>
      <button type="submit" class="btn btn-primary" disabled={busy}>Save set</button>
    </div>
  </form>
</Modal>
