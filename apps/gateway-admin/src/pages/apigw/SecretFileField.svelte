<script lang="ts">
  import Field from '../../components/Field.svelte';
  import { SECRET_FILE_HINT } from '../../lib/idproviders';

  // A secret is configured as the path of a file that holds it, never as a value: the panel
  // never sees, stores or shows the secret itself.
  let {
    id,
    label,
    value = $bindable(),
    error = '',
    what = 'secret',
    optional = false,
    placeholder = '/srv/ployrix-gateway/secrets/client-secret',
  }: { id: string; label: string; value: string; error?: string; what?: string; optional?: boolean; placeholder?: string } = $props();
</script>

<Field {id} {label} {error} hint="{optional ? 'Optional. ' : ''}{SECRET_FILE_HINT.replace('the secret', `the ${what}`).replace('The secret itself', `The ${what} itself`)}">
  <input {id} class="input mono" bind:value autocomplete="off" spellcheck="false" {placeholder} aria-invalid={!!error} />
</Field>
