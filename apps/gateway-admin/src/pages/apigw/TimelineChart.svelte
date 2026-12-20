<script lang="ts">
  import { bucketLabel, chartGeometry, count, peak, type TimelinePoint } from '../../lib/apianalytics';

  // Requests per bucket as bars, the error part of each bar in red. No library: plain SVG
  // scaled to the panel's width; labels stay HTML so they keep their size.
  let { points, bucketSeconds }: { points: TimelinePoint[]; bucketSeconds: number } = $props();

  const W = 720;
  const H = 150;
  const g = $derived(chartGeometry(points, W, H));
  const top = $derived(peak(points));
  const totalErrors = $derived(points.reduce((n, p) => n + p.errors, 0));
  const totalRequests = $derived(points.reduce((n, p) => n + p.requests, 0));
  const first = $derived(points[0]);
  const mid = $derived(points[Math.floor(points.length / 2)]);
  const last = $derived(points[points.length - 1]);
  const summary = $derived(
    top
      ? `${count(totalRequests)} requests and ${count(totalErrors)} errors; the busiest ${bucketSeconds === 60 ? 'minute' : 'hour'} was ${bucketLabel(top.start_unix, bucketSeconds)} with ${count(top.requests)} requests.`
      : 'No requests in this window.',
  );
</script>

<figure class="m-0 flex flex-col gap-2">
  <div class="flex items-center gap-4 text-[13px] text-muted" aria-hidden="true">
    <span class="flex items-center gap-1.5"><span class="size-2 rounded-sm bg-line-strong"></span>Requests</span>
    <span class="flex items-center gap-1.5"><span class="size-2 rounded-sm bg-bad"></span>Errors (4xx, 5xx)</span>
  </div>
  <div class="grid grid-cols-[auto_minmax(0,1fr)] gap-x-2">
    <div class="flex h-[150px] flex-col justify-between text-right text-[12px] text-faint tabular-nums" aria-hidden="true">
      <span>{count(g.max)}</span><span>{count(g.max / 2)}</span><span>0</span>
    </div>
    <svg viewBox="0 0 {W} {H}" preserveAspectRatio="none" class="h-[150px] w-full" role="img" aria-label={summary}>
      {#each g.ticks as t (t)}
        <line x1="0" x2={W} y1={H - (t / g.max) * H} y2={H - (t / g.max) * H} stroke="var(--p-line)" stroke-width="1" vector-effect="non-scaling-stroke" />
      {/each}
      <line x1="0" x2={W} y1={H} y2={H} stroke="var(--p-line-strong)" stroke-width="1" vector-effect="non-scaling-stroke" />
      {#each g.bars as b (b.start)}
        <g>
          <title>{bucketLabel(b.start, bucketSeconds)}: {count(b.requests)} requests, {count(b.errors)} errors</title>
          <rect x={b.x} y={0} width={b.w} height={H} fill="transparent" />
          {#if b.h > 0}<rect x={b.x} y={H - b.h} width={b.w} height={b.h} fill="var(--p-line-strong)" />{/if}
          {#if b.e > 0}<rect x={b.x} y={H - b.e} width={b.w} height={b.e} fill="var(--p-bad)" />{/if}
        </g>
      {/each}
    </svg>
    <span></span>
    <div class="flex justify-between text-[12px] text-faint tabular-nums" aria-hidden="true">
      <span>{first ? bucketLabel(first.start_unix, bucketSeconds) : ''}</span>
      <span>{mid ? bucketLabel(mid.start_unix, bucketSeconds) : ''}</span>
      <span>{last ? bucketLabel(last.start_unix, bucketSeconds) : ''}</span>
    </div>
  </div>
  <figcaption class="text-[13px] text-muted">{summary}</figcaption>
</figure>
