<script lang="ts">
  export type Tone = 'ok' | 'warn' | 'bad' | 'busy' | 'neutral';
  let { tone, text }: { tone: Tone; text: string } = $props();
  // A soft tag with a dot and a word: colour carries the state at a glance, the word for
  // everyone (the dot pulses while something is in progress).
  const dot: Record<Tone, string> = { ok: 'bg-ok', warn: 'bg-warn', bad: 'bg-bad', busy: 'bg-busy animate-pulse', neutral: 'bg-faint' };
</script>

<span class="pill" data-tone={tone}>
  <span class="size-1.5 shrink-0 rounded-full {dot[tone]}" aria-hidden="true"></span>{text}
</span>
