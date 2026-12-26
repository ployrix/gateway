<script lang="ts">
  import Icon from '../../components/Icon.svelte';
  import { api } from '../../lib/api';
  import { inTheWay, readiness, servedLine, type PlannedDomain, type Readiness } from '../../lib/domains';
  import { dateTime } from '../../lib/format';

  // After a domain was applied: follows its certificate until it is there, so that nobody opens
  // the site too early, and says why when it does not come.
  let { plan, onclose }: { plan: PlannedDomain; onclose: () => void } = $props();

  const https = $derived(plan.url.startsWith('https:'));
  /** What DNS lacked when it was asked last. */
  let warnings = $derived(plan.warnings);
  let answer = $state.raw<Readiness | null>(null);
  const now = $derived<Readiness>(https ? (answer ?? { state: 'waiting', names: plan.names }) : { state: 'ready', proven: false, distrusted: [] });
  const doubts = $derived(inTheWay(plan, now, warnings));
  /** The button that was pressed is gone; the keyboard goes on here. */
  const focus = (el: HTMLElement) => el.focus();

  $effect(() => {
    if (!https) return;
    const { names, document: doc } = plan;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let left = false;
    const look = async () => {
      try {
        answer = readiness(names, await api.certificates(), Date.now() / 1000, doc);
        // What was missing in DNS may be there by now: a new plan for the same domain says so.
        if (answer.state === 'ready' && warnings.length) warnings = (await api.domainPlan(plan.request)).warnings;
      } catch {
        // Kept as it was; the next look may answer.
      }
      if (!left && answer?.state !== 'ready') timer = setTimeout(look, 2000);
    };
    void look();
    return () => {
      left = true;
      clearTimeout(timer);
    };
  });
</script>

<div class="flex flex-col gap-3.5 text-sm">
  <div role="status" class="flex flex-col gap-3.5">
    <div>
      {#if now.state === 'ready'}
        <p class="flex items-center gap-2 font-medium text-ok"><Icon name="check" />{servedLine(plan, now, doubts)}</p>
      {:else if now.state === 'waiting'}
        <p>The certificate for {now.names.join(' and ')} is on its way. This takes a few seconds once the {now.names.length === 1 ? 'name leads' : 'names lead'} to this server.</p>
      {:else if now.file}
        <p class="font-medium text-warn">There is a problem with the certificate for {now.names.join(' and ')}.</p>
        <p class="mt-1 whitespace-pre-line [overflow-wrap:anywhere]">{now.error}</p>
        <p class="mt-1 text-muted">It comes from a file, so the gateway does not get another one by itself. Renew or repair the file, or import another certificate.</p>
      {:else}
        <p class="font-medium text-warn">There is no certificate for {now.names.join(' and ')} yet.</p>
        <p class="mt-1 whitespace-pre-line [overflow-wrap:anywhere]">{now.error}</p>
        <p class="mt-1 text-muted">{now.names.length === 1 ? 'The name has' : 'Both names have'} to lead to this server, and port 80 has to be open to the internet. The gateway tries again by itself{now.next ? `, next on ${dateTime(now.next)}` : ''}.</p>
      {/if}
    </div>
    {#if doubts.length}<ul class="list-disc pl-5 text-warn [overflow-wrap:anywhere]">{#each doubts as d, i (i)}<li>{d}</li>{/each}</ul>{/if}
  </div>
  <div class="flex justify-end gap-2">
    {#if now.state === 'failing'}<a class="btn" href={now.file ? '#/config/certificates' : '#/config/acme'} onclick={onclose}>Certificates</a>{/if}
    <a class="btn" href={plan.url} target="_blank" rel="noreferrer">Open {plan.url}</a>
    <button type="button" class="btn btn-primary" onclick={onclose} {@attach focus}>Done</button>
  </div>
</div>
