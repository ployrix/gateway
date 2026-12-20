<script lang="ts">
  import CodeEditor from '../../components/CodeEditor.svelte';
  import ComboInput from '../../components/ComboInput.svelte';
  import Field from '../../components/Field.svelte';
  import PathListInput from '../../components/PathListInput.svelte';
  import { MAX_PAGE_BYTES, PreviewSource, MAX_STATUS_ENTRIES, PAGE_KEY_SUGGESTIONS, pageKeyProblem, sampleFor, STATUS_SUGGESTIONS, statusEntryProblem, utf8Bytes, type ErrorPagesForm } from '../../lib/errorpages';
  import { api, errorPagePreviewUrl } from '../../lib/api';
  import { formatBytes } from '../../lib/settings';

  // A route's own error pages: pages by code or class with a live preview, the upstream codes
  // to replace, and an optional directory of pages on the gateway's host.
  let { ep = $bindable(), errors }: { ep: ErrorPagesForm; errors: Record<string, string> } = $props();

  const STARTER = '<!doctype html>\n<html lang="en">\n<head>\n  <meta charset="utf-8">\n  <title>{{status}} {{reason}}</title>\n</head>\n<body>\n  <h1>{{status}} {{reason}}</h1>\n  <p>Request {{request_id}} on {{host}}.</p>\n</body>\n</html>\n';

  let selected = $state(0);
  let newKey = $state('');
  let keyError = $state('');

  const cur = $derived(ep.pages.length ? Math.min(selected, ep.pages.length - 1) : -1);
  const page = $derived(cur >= 0 ? ep.pages[cur] : undefined);
  const sample = $derived(sampleFor(page?.key.trim() ?? ''));
  const bytes = $derived(page ? utf8Bytes(page.html) : 0);
  // The filled page is made by the admin server and served with a policy of its own, so the
  // page's own styles apply; the frame is refreshed shortly after the editor stops changing.
  const previews = new PreviewSource((r) => api.errorPagePreview(r.html, r.status, r.host));
  let previewId = $state('');
  let previewRequestId = $state('');
  let previewError = $state('');

  $effect(() => {
    const html = page?.html;
    const { status, host } = sample;
    if (html === undefined) {
      previews.cancel();
      previewId = '';
      return;
    }
    if (utf8Bytes(html) > MAX_PAGE_BYTES) {
      previews.cancel();
      previewError = 'The page is over 64 KiB, so it is not previewed.';
      return;
    }
    previews.request(
      { html, status, host },
      (p) => {
        previewId = p.id;
        previewRequestId = p.request_id;
        previewError = '';
      },
      (m) => (previewError = m),
    );
  });
  $effect(() => () => previews.cancel());

  const keyOptions = $derived(PAGE_KEY_SUGGESTIONS.filter((k) => !ep.pages.some((p) => p.key === k)));
  // The chips show the reason of an invalid entry themselves.
  const statusError = $derived(ep.status.some((s) => statusEntryProblem(s) !== null) ? '' : errors.ep_status);

  function addPage(raw = newKey) {
    const key = raw.trim().toLowerCase();
    const why = pageKeyProblem(key);
    if (why) return void (keyError = `"${key}" ${why}.`);
    const at = ep.pages.findIndex((p) => p.key === key);
    if (at >= 0) {
      selected = at;
      keyError = '';
      newKey = '';
      return;
    }
    ep.pages = [...ep.pages, { key, html: STARTER }];
    selected = ep.pages.length - 1;
    newKey = '';
    keyError = '';
  }

  function removePage(i: number) {
    ep.pages = ep.pages.filter((_, j) => j !== i);
    if (selected >= i && selected > 0) selected--;
  }
</script>

<section class="flex flex-col gap-2.5" aria-label="Error pages">
  <label class="flex items-center gap-2 font-medium"><input type="checkbox" bind:checked={ep.on} /> Custom error pages</label>
  {#if ep.on}
    {#if errors.ep}<p class="field-error mt-0" role="alert">{errors.ep}</p>{/if}
    <p class="text-xs text-muted">Shown instead of the gateway's own pages for this route. A page is chosen by the exact code, then by its class (4xx, 5xx), then the built-in page is used. Clients that ask for JSON or plain text keep the built-in answer.</p>

    <fieldset class="m-0 flex min-w-0 flex-col gap-2 border-0 p-0">
      <legend class="label">Pages</legend>
      {#if ep.pages.length}
        <div class="flex flex-wrap gap-1" role="group" aria-label="Pages by code">
          {#each ep.pages as p, i (i)}
            <span class="inline-flex items-center rounded-md border {errors[`ep_page.${i}`] ? 'border-bad text-bad' : i === cur ? 'border-fg bg-hover text-fg' : 'border-line text-muted'}">
              <button type="button" class="mono cursor-pointer px-2 py-0.5 text-[13px] leading-5" aria-pressed={i === cur} onclick={() => (selected = i)}>{p.key || '(no code)'}</button>
              <button type="button" class="grid size-5 cursor-pointer place-items-center rounded text-muted hover:bg-hover hover:text-fg" aria-label="Remove the {p.key} page" onclick={() => removePage(i)}>
                <svg viewBox="0 0 12 12" class="size-2.5" aria-hidden="true"><path d="M2.5 2.5l7 7m0-7l-7 7" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" fill="none" /></svg>
              </button>
            </span>
          {/each}
        </div>
      {/if}
      <div class="flex items-start gap-2">
        <label class="sr-only" for="mw-ep-key">Code or class of a new page</label>
        <!-- Enter adds the typed key instead of submitting the route form (a picked suggestion stops the event first). -->
        <!-- svelte-ignore a11y_no_static_element_interactions -->
        <div class="w-40" onkeydown={(e) => { if (e.key === 'Enter' && !e.defaultPrevented) { e.preventDefault(); addPage(); } }}>
          <ComboInput id="mw-ep-key" bind:value={newKey} suggestions={keyOptions} mode="prefix" placeholder="404 or 5xx" invalid={!!keyError} describedby="mw-ep-key-hint" onpick={(k) => addPage(k)} />
        </div>
        <button type="button" class="btn btn-sm mt-0.5" onclick={() => addPage()}>Add page</button>
      </div>
      {#if keyError}<p class="field-error mt-0" role="alert">{keyError}</p>{:else}<p id="mw-ep-key-hint" class="text-xs text-muted">A code within 400-599 (404, 503) or a class (4xx, 5xx).</p>{/if}
      {#if errors.ep_pages}<p class="field-error mt-0" role="alert">{errors.ep_pages}</p>{/if}

      {#if page}
        <div class="flex flex-col gap-2">
          <div class="flex items-baseline justify-between gap-2">
            <label class="label mb-0" for="mw-ep-html">HTML of the <span class="mono">{page.key}</span> page</label>
            <span class="mono text-xs text-muted tabular-nums {bytes > MAX_PAGE_BYTES ? 'text-bad' : ''}">{formatBytes(bytes)} of 64 KiB</span>
          </div>
          <CodeEditor id="mw-ep-html" bind:value={page.html} language="html" label="HTML of the {page.key} page" class="h-56" invalid={!!errors[`ep_page.${cur}`]} describedby="mw-ep-html-hint" />
          {#if errors[`ep_page.${cur}`]}<p class="field-error mt-0">{errors[`ep_page.${cur}`]}</p>{/if}
          <p id="mw-ep-html-hint" class="text-xs text-muted"><span class="mono">{'{{status}}'}</span>, <span class="mono">{'{{reason}}'}</span>, <span class="mono">{'{{request_id}}'}</span> and <span class="mono">{'{{host}}'}</span> are replaced with HTML-escaped values.</p>
          <div class="overflow-hidden rounded-lg border border-line">
            <div class="flex items-baseline justify-between gap-2 border-b border-line bg-sunken px-3 py-1.5 text-xs text-muted">
              <span>Preview</span>
              <span class="mono tabular-nums">{sample.status} {sample.reason} · {previewRequestId || sample.request_id} · {sample.host}</span>
            </div>
            {#if previewId}
              <!-- Served by the admin server with its own policy: no scripts, no network, inline styles and data: images only. -->
              <iframe sandbox="" src={errorPagePreviewUrl(previewId)} title="Preview of the {page.key} page" class="block h-48 w-full bg-white"></iframe>
            {:else if !previewError}
              <div class="grid h-48 place-items-center bg-white text-xs text-muted">Preparing the preview...</div>
            {/if}
          </div>
          {#if previewError}<p class="field-error mt-0" role="alert">Preview: {previewError}</p>{/if}
        </div>
      {/if}
    </fieldset>

    <Field id="mw-ep-status" label="Status codes" error={statusError} hint="Codes (404) or ranges (500-599) within 400-599, up to {MAX_STATUS_ENTRIES}. The app's responses with these codes are replaced when the option below is on.">
      <PathListInput id="mw-ep-status" label="Status codes" value={ep.status} onchange={(l) => (ep.status = l)} validate={statusEntryProblem} suggestions={STATUS_SUGGESTIONS} max={MAX_STATUS_ENTRIES} placeholder="500-599" />
    </Field>
    <div>
      <label class="flex items-center gap-2"><input type="checkbox" bind:checked={ep.intercept} /> Replace the app's error responses</label>
      <p class="field-hint">Replaces the app's own error responses for these codes; its body and headers are dropped.</p>
    </div>
    <Field id="mw-ep-dir" label="Pages directory" error={errors.ep_dir} hint="Optional. Absolute directory on the gateway's host with files named after the keys (404.html, 5xx.html), read when the configuration is applied.">
      <input id="mw-ep-dir" class="input mono" bind:value={ep.dir} placeholder="/srv/errors" autocomplete="off" autocapitalize="off" spellcheck="false" aria-invalid={!!errors.ep_dir} />
    </Field>
  {/if}
</section>
