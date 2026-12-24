<script lang="ts">
  import Field from '../../components/Field.svelte';
  import { AUTH_KINDS, type ApiAuthForm } from '../../lib/apigw';
  import QuotaFields from '../apigw/QuotaFields.svelte';

  // API authentication of a route (the API Gateway module): API key, JWT, token introspection
  // browser login or LDAP password, and the route's own quota. Errors come from the form's own checks and from
  // the gateway's validation of the whole document.
  type Ref = { id: string; tenant: string };
  let {
    f = $bindable(),
    errors,
    providers,
    introspection = [],
    oidc = [],
    ldap = [],
    moduleOff = false,
  }: { f: ApiAuthForm; errors: Record<string, string>; providers: Ref[]; introspection?: Ref[]; oidc?: Ref[]; ldap?: Ref[]; moduleOff?: boolean } = $props();

  const choices = $derived(f.kind === 'jwt' ? providers : f.kind === 'introspection' ? introspection : f.kind === 'oidc' ? oidc : ldap);
  const isPerson = $derived(f.kind === 'oidc' || f.kind === 'ldap');
  const isToken = $derived(f.kind === 'jwt' || f.kind === 'introspection');
</script>

<section class="flex flex-col gap-3 rounded-lg border border-line px-3 py-3" aria-labelledby="aa-title">
  <div>
    <h3 id="aa-title" class="h2">API authentication</h3>
    <p class="text-xs text-muted">Callers must present a consumer's API key, a token, a browser session or a password of your directory. Refused requests never reach the upstream.</p>
  </div>
  {#if moduleOff}
    <p class="rounded-lg border border-warn/30 bg-warn-soft px-3 py-2 text-[13px]" role="alert">The API Gateway module is switched off, so the gateway refuses this setting. Remove it here or enable the module in <a class="link" href="#/settings/modules">Modules</a>.</p>
  {/if}
  <div class="flex flex-wrap gap-x-5 gap-y-1" role="radiogroup" aria-label="Authentication">
    {#each AUTH_KINDS as k (k.id)}
      <label class="flex items-center gap-2"><input type="radio" name="aa-kind" value={k.id} bind:group={f.kind} /> {k.label}</label>
    {/each}
  </div>
  {#if errors.auth}<p class="field-error" role="alert">{errors.auth}</p>{/if}

  {#if f.kind === 'api_key'}
    <fieldset class="m-0 min-w-0 border-0 p-0">
      <legend class="label">Where the key is read from</legend>
      <div class="flex flex-col gap-1">
        <label class="flex items-center gap-2"><input type="radio" name="aa-hdr" value="default" bind:group={f.header_mode} /> <span><code class="mono">Authorization: Bearer</code> or <code class="mono">X-API-Key</code></span></label>
        <label class="flex items-center gap-2"><input type="radio" name="aa-hdr" value="custom" bind:group={f.header_mode} /> Only this header</label>
      </div>
    </fieldset>
    {#if f.header_mode === 'custom'}
      <Field id="aa-header" label="Key header" error={errors.auth_header}><input id="aa-header" class="input mono" bind:value={f.header} autocomplete="off" spellcheck="false" placeholder="X-Partner-Key" aria-invalid={!!errors.auth_header} /></Field>
    {/if}
    <Field id="aa-query" label="Query parameter" error={errors.auth_query} hint="Optional: also accept ?name=<key>. Off by default because URLs end up in logs.">
      <input id="aa-query" class="input mono" bind:value={f.query_parameter} autocomplete="off" spellcheck="false" aria-invalid={!!errors.auth_query} />
    </Field>
  {:else if f.kind !== 'none'}
    <Field id="aa-provider" label={f.kind === 'oidc' ? 'OIDC client' : f.kind === 'ldap' ? 'LDAP directory' : f.kind === 'jwt' ? 'JWT provider' : 'Introspection provider'} error={errors.auth_provider}
      hint={f.kind === 'oidc' ? 'Visitors without a session are sent to the provider to log in (GET and HEAD; other methods get 401). Needs https listeners.' : f.kind === 'ldap' ? "The browser asks for a name and a password, and the directory checks them. Ten wrong ones in five minutes lock an address out for fifteen; Login guard changes the numbers. Use https listeners: the password comes with every request." : f.kind === 'jwt' ? "Tokens are read from Authorization: Bearer and checked with the provider's keys." : "Opaque tokens from Authorization: Bearer are checked at the provider's introspection endpoint (answers are cached)."}>
      <select id="aa-provider" class="input" bind:value={f.provider} aria-invalid={!!errors.auth_provider}>
        <option value="">Choose…</option>
        {#each choices as p (p.id)}<option value={p.id}>{p.id}{p.tenant ? ` (tenant ${p.tenant})` : ''}</option>{/each}
        {#if f.provider && !choices.some((p) => p.id === f.provider)}<option value={f.provider}>{f.provider} (missing)</option>{/if}
      </select>
    </Field>
    {#if isToken}
      <label class="flex items-center gap-2"><input type="checkbox" bind:checked={f.require_consumer} /> Require a consumer: refuse (403) tokens whose subject is no enabled consumer's</label>
      <label class="flex items-center gap-2"><input type="checkbox" bind:checked={f.forward_token} /> Pass the token on to the upstream</label>
    {/if}
  {/if}

  {#if f.kind !== 'none'}
    {#if isPerson}
      <Field id="aa-groups" label="Allowed groups" error={errors.auth_groups} hint={f.kind === 'ldap' ? 'One per line: a name (ops), which any group of that name has, or a whole entry (cn=ops,ou=groups,dc=example,dc=com). A user in none of them gets 403. Empty: everybody in the directory.' : 'One per line, exactly as the provider writes them. A user in none of them gets 403. Empty: everybody who can log in.'}>
        <textarea id="aa-groups" class="input mono h-16" bind:value={f.groups} spellcheck="false" autocapitalize="off" aria-invalid={!!errors.auth_groups}></textarea>
      </Field>
    {:else}
      <Field id="aa-scopes" label="Required scopes" error={errors.auth_scopes} hint="One per line. Every one must be granted; otherwise 403. Empty: any valid credential.">
        <textarea id="aa-scopes" class="input mono h-16" bind:value={f.scopes} spellcheck="false" autocapitalize="off" aria-invalid={!!errors.auth_scopes}></textarea>
      </Field>
    {/if}
    <div class="grid gap-3.5 sm:grid-cols-2">
      {#if f.kind === 'ldap'}
        <Field id="aa-user" label="User header" error={errors.auth_user_header} hint="Optional: the user's name upstream (X-User). Copies sent by the client are removed.">
          <input id="aa-user" class="input mono" bind:value={f.user_header} autocomplete="off" spellcheck="false" aria-invalid={!!errors.auth_user_header} />
        </Field>
      {:else}
        <Field id="aa-consumer" label="Consumer header" error={errors.auth_consumer_header} hint="Optional: send the consumer id upstream in this header (X-Consumer-Id). Copies sent by the client are removed.">
          <input id="aa-consumer" class="input mono" bind:value={f.consumer_header} autocomplete="off" spellcheck="false" aria-invalid={!!errors.auth_consumer_header} />
        </Field>
      {/if}
      {#if isPerson}
        <Field id="aa-email" label="E-mail header" error={errors.auth_email_header} hint="Optional: the user's e-mail address upstream (X-User-Email).">
          <input id="aa-email" class="input mono" bind:value={f.email_header} autocomplete="off" spellcheck="false" aria-invalid={!!errors.auth_email_header} />
        </Field>
        <Field id="aa-gheader" label="Groups header" error={errors.auth_groups_header} hint="Optional: the user's groups upstream, separated by commas (X-User-Groups).">
          <input id="aa-gheader" class="input mono" bind:value={f.groups_header} autocomplete="off" spellcheck="false" aria-invalid={!!errors.auth_groups_header} />
        </Field>
      {/if}
    </div>

    <fieldset class="m-0 flex min-w-0 flex-col gap-2 border-0 p-0">
      <legend class="label">Quota on this route</legend>
      <div class="flex flex-col gap-1">
        <label class="flex items-start gap-2"><input type="radio" class="mt-1" name="aa-quota" value="inherit" bind:group={f.quota_mode} /> <span>Consumers' and keys' own quotas apply</span></label>
        <label class="flex items-start gap-2"><input type="radio" class="mt-1" name="aa-quota" value="custom" bind:group={f.quota_mode} /> <span>This route's own quota, counted per caller, instead of theirs</span></label>
        <label class="flex items-start gap-2"><input type="radio" class="mt-1" name="aa-quota" value="exempt" bind:group={f.quota_mode} /> <span>Exempt: no quota on this route</span></label>
      </div>
      {#if f.quota_mode === 'custom'}
        <QuotaFields bind:f={f.quota} {errors} id="aa-quota" prefix="route_quota_" />
      {/if}
      {#if errors.auth_quota}<p class="field-error" role="alert">{errors.auth_quota}</p>{/if}
    </fieldset>
  {/if}
</section>
