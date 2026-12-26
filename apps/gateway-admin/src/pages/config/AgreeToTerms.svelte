<script lang="ts">
  // Whoever turns automatic certificates on agrees to the issuer's terms: asked, never ticked for them.
  let { agreed = $bindable(false) }: { agreed: boolean } = $props();
</script>

<label class="flex items-start gap-2 text-sm"><input class="mt-0.5" type="checkbox" bind:checked={agreed} /><span>I agree to the <a class="link" href="https://letsencrypt.org/repository/" target="_blank" rel="noreferrer">terms of service of Let's Encrypt</a>, which issues the certificates at no charge</span></label>
