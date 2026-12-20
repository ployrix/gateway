<script lang="ts">
  import Icon from '../../components/Icon.svelte';
</script>

<p class="flex items-start gap-2 rounded-lg border border-warn/30 bg-warn-soft px-3 py-2.5" role="alert">
  <Icon name="alert" class="mt-0.5 size-4 shrink-0 text-warn" />
  <span>The gateway may then connect to loopback, private and link-local addresses. Turn this on only for an identity provider on your own network, and only with a URL you control.</span>
</p>
