<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon from './Icon.svelte';
  import Logo from './Logo.svelte';
  import ThemeToggle from './ThemeToggle.svelte';

  let { title, children }: { title: string; children: Snippet } = $props();

  const points = [
    { icon: 'traffic', title: 'Routes, upstreams and certificates', text: 'One versioned configuration, validated before it goes live.' },
    { icon: 'lock', title: 'Locked down by default', text: 'Two-factor sign-in, roles, API tokens with scopes and an audit log.' },
    { icon: 'backups', title: 'Yours end to end', text: 'Self-hosted, sealed backups, nothing leaves your server.' },
  ] as const;
</script>

<div class="grid min-h-dvh lg:grid-cols-[minmax(0,5fr)_minmax(0,6fr)]">
  <!-- Brand panel: always dark, like the logo's own background. -->
  <aside class="theme-dark sidebar-skin relative hidden overflow-hidden border-r border-white/5 text-white lg:flex lg:flex-col lg:justify-between lg:p-12">
    <div class="relative"><Logo size={44} onDark /></div>
    <div class="relative max-w-md">
      <p class="text-[2rem] leading-[1.15] font-semibold tracking-tight">Your gateway.<br />Your rules.</p>
      <p class="mt-3 text-[16px] text-white/65">The reverse proxy and load balancer that ships with Ployrix, run on its own.</p>
      <ul class="mt-9 flex flex-col gap-5">
        {#each points as p (p.title)}
          <li class="flex gap-3.5">
            <span class="grid size-9 shrink-0 place-items-center rounded-lg border border-white/10 bg-white/5 text-brand"><Icon name={p.icon} class="size-[18px]" /></span>
            <span>
              <span class="block text-sm font-medium">{p.title}</span>
              <span class="block text-[14px] text-white/55">{p.text}</span>
            </span>
          </li>
        {/each}
      </ul>
    </div>
    <p class="relative text-xs text-white/40">Ployrix Gateway admin</p>
  </aside>

  <main class="relative grid place-items-center px-4 py-10">
    <div class="w-full max-w-[25rem]">
      <div class="mb-8 flex justify-center lg:hidden"><Logo size={40} /></div>
      <div class="card overflow-hidden">
        <div class="brand-bar h-1" aria-hidden="true"></div>
        <div class="p-7">
          <h1 class="mb-5 text-[20px] leading-7 font-bold tracking-[-0.015em]">{title}</h1>
          {@render children()}
        </div>
      </div>
      <div class="mt-5 flex justify-center"><ThemeToggle /></div>
    </div>
  </main>
</div>
