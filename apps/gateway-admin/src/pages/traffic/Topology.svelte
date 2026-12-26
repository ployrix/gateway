<script lang="ts">
  import Panel from '../../components/Panel.svelte';
  import StatusBadge from '../../components/StatusBadge.svelte';
  import { countHealth, HEALTH_BADGE, healthSummary, healthTone } from '../../lib/health';
  import { topology, type TopoUpstream } from '../../lib/topology';
  import type { GatewayDoc, GatewayStatus } from '../../lib/types';

  // Listener → host → route → upstream → targets, from the running
  // document; target health from the gateway's status when it answers.
  let { doc, status }: { doc: GatewayDoc; status: GatewayStatus | null } = $props();
  const t = $derived(topology(doc, status));

  // Unchecked targets (no health check) are never counted as healthy.
  const counts = (u: TopoUpstream) => countHealth(u.targets.flatMap((x) => (x.health ? [x.health] : [])));
  function upTone(u: TopoUpstream): 'ok' | 'warn' | 'bad' | 'neutral' {
    if (!status) return 'neutral';
    return healthTone(counts(u));
  }
</script>

{#snippet upstream(u: TopoUpstream)}
  <span class="inline-flex flex-wrap items-center gap-1">
    <span title={status ? healthSummary(counts(u)) : undefined}><StatusBadge tone={upTone(u)} text={status ? `${u.id} ${u.healthy}/${u.targets.length}` : u.id} /></span>
    {#each u.targets as x (x.address)}
      {const down = $derived(x.health === 'unhealthy' || x.health === 'failing')}
      <span class="mono text-[13px] {down ? 'text-bad' : 'text-muted'}" title={x.health === null ? 'not reported' : (HEALTH_BADGE[x.health].title ?? x.health)}>{x.address}{down ? ' ✕' : ''}</span>
    {/each}
    {#if u.fallback}<span class="text-[13px] text-muted">if all are down: {u.fallback}</span>{/if}
  </span>
{/snippet}

<Panel title="Topology" description={status ? 'How traffic flows, with live target health.' : 'How traffic flows. Target health is not shown: the gateway did not answer.'}>
  <div class="flex flex-col gap-4">
    {#each t.listeners as l (l.name)}
      <div>
        <p class="font-medium">{l.name} <span class="chip">{l.protocol}</span> <span class="mono text-[13px] text-muted">{l.address}</span></p>
        <ul class="mt-1 ml-2 flex flex-col gap-2 border-l border-line pl-3">
          {#each l.hosts as h (h.host)}
            <li>
              <p class="mono text-sm">{h.host === '*' ? '* (any host)' : h.host}{#if h.noCertificate} <StatusBadge tone="warn" text="no certificate names it" />{/if}</p>
              <ul class="ml-2 flex flex-col gap-1 border-l border-line pl-3 text-sm">
                {#each h.routes as r (r.id)}
                  <li class="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                    <span class="mono">{r.path}</span>
                    {#if r.methods.length}<span class="text-[13px] text-muted">{r.methods.join('/')}</span>{/if}
                    {#if r.headers.length}<span class="text-[13px] text-muted">header {r.headers.join(', ')}</span>{/if}
                    {#if r.priority}<span class="text-[13px] text-muted">priority {r.priority}</span>{/if}
                    <span class="text-muted">→</span>
                    {#if r.upstream}{@render upstream(r.upstream)}{:else}<span class="mono">{r.action}{r.target ? ` ${r.target}` : ''}</span>{/if}
                    {#if r.asks}<span class="text-[13px] text-muted">asks {r.asks} first</span>{/if}
                    {#if r.mirror}<span class="text-[13px] text-muted">copies {r.mirror}</span>{/if}
                    <span class="text-[13px] text-muted">route {r.id}</span>
                  </li>
                {/each}
              </ul>
            </li>
          {/each}
          {#each l.tcp as c (c.id)}
            <li class="flex flex-wrap items-center gap-2 text-sm">
              <span class="mono">TLS name {c.sni}</span><span class="text-muted">→</span>
              {#if c.upstream}{@render upstream(c.upstream)}{:else}<span class="text-bad">unknown upstream</span>{/if}
              <span class="text-[13px] text-muted">TCP route {c.id}{c.tls ? ', TLS ends here' : ''}</span>
              {#if c.noCertificate}<StatusBadge tone="warn" text="no certificate names it" />{/if}
            </li>
          {/each}
          {#each l.udp as d (d.id)}
            <li class="flex flex-wrap items-center gap-2 text-sm">
              <span>Every datagram</span><span class="text-muted">→</span>
              {#if d.upstream}{@render upstream(d.upstream)}{:else}<span class="text-bad">unknown upstream</span>{/if}
              <span class="text-[13px] text-muted">UDP route {d.id}</span>
            </li>
          {/each}
          {#if !l.hosts.length && !l.tcp.length && !l.udp.length}<li class="text-sm text-muted">No routes on this listener.</li>{/if}
        </ul>
      </div>
    {/each}
    {#if t.unused.length}
      <div>
        <p class="font-medium">Upstreams no route uses</p>
        <ul class="mt-1 ml-2 flex flex-col gap-1 border-l border-line pl-3 text-sm">
          {#each t.unused as u (u.id)}<li>{@render upstream(u)}</li>{/each}
        </ul>
      </div>
    {/if}
  </div>
</Panel>
