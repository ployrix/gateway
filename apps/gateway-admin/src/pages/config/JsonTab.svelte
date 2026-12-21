<script lang="ts">
  import CodeEditor from '../../components/CodeEditor.svelte';
  import Panel from '../../components/Panel.svelte';
  import type { ConfigDraft } from '../../lib/draft.svelte';
  import { pretty } from '../../lib/gwconfig';
  import { locatePath, parsePath } from '../../lib/jsonpath';

  let { draft, canWrite }: { draft: ConfigDraft; canWrite: boolean } = $props();
  let editor = $state<ReturnType<typeof CodeEditor>>();

  /** Moves the editor to where `path` is in the text (or the deepest part of it that exists). */
  function goTo(path: string) {
    const at = locatePath(draft.text, parsePath(path));
    if (at) editor?.reveal(at.line, at.column);
  }
</script>

<Panel title="Document" description="The whole gateway configuration. Suggestions come from the gateway's own schema.">
  {#snippet actions()}
    {#if canWrite}<button class="btn btn-sm" onclick={() => draft.doc && (draft.text = pretty(draft.doc))} disabled={!draft.usable}>Format</button>{/if}
  {/snippet}
  <div class="flex flex-col gap-2.5">
    <CodeEditor
      bind:this={editor}
      id="cfg-json-editor"
      label="Gateway configuration (JSON)"
      bind:value={draft.text}
      schema={draft.schema}
      readonly={!canWrite}
      invalid={!!draft.problem || draft.check.state === 'bad'}
      problemLine={draft.problem?.line ?? null}
      describedby="cfg-json-status"
      class="h-[58vh] min-h-[24rem]"
    />
    <div id="cfg-json-status" class="min-h-5" role="status">
      {#if draft.problem}
        <p class="text-bad">
          Line {draft.problem.line}, column {draft.problem.column}: {draft.problem.message}
          <button type="button" class="link ml-1" onclick={() => draft.problem && editor?.reveal(draft.problem.line, draft.problem.column)}>Go to line</button>
        </p>
      {:else if draft.check.state === 'checking'}<p class="text-muted">{draft.check.message}</p>
      {:else if draft.check.state === 'ok'}<p class="text-ok">{draft.check.message}</p>
      {:else if draft.check.state === 'bad' && draft.check.errors?.length}
        <p class="text-bad">The gateway rejects this configuration:</p>
        <ul class="mt-1 flex flex-col gap-0.5">
          {#each draft.check.errors as e, i (i)}
            <li class="text-bad">
              {#if e.path}<button type="button" class="link mono" onclick={() => goTo(e.path)}>{e.path}</button>:{/if}
              {e.message}
            </li>
          {/each}
        </ul>
      {:else if draft.check.state === 'bad'}<p class="text-bad">{draft.check.message}</p>
      {/if}
      {#if draft.check.state === 'bad' && draft.check.hint}<p class="mt-1 text-muted">{draft.check.hint}</p>{/if}
    </div>
    <p class="text-xs text-muted">
      <kbd class="chip">Ctrl</kbd> + <kbd class="chip">Space</kbd> suggests keys and values. <kbd class="chip">Tab</kbd> indents; press <kbd class="chip">Esc</kbd> first to move on to the next control.
      {#if draft.schemaError}Suggestions are unavailable: {draft.schemaError}{/if}
      {#if !canWrite}Your role can read the configuration but not change it.{/if}
    </p>
  </div>
</Panel>
