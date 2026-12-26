---
title: API gateway and AI gateway
description: "Protect an API with API keys, JWT or OpenID Connect, give each caller limits and quotas, and offer one OpenAI-compatible endpoint over several AI providers."
---

An API gateway checks who is calling an API before the request reaches your application. It knows callers (called consumers), their keys, what each may do, and how many requests each may make. An AI gateway is the same idea for language models: your callers use one endpoint with one key, and the gateway chooses the provider, counts tokens and enforces budgets.

Use this page when you offer an API to other teams or customers, or when several applications need AI models and you want one place for keys, limits and cost. At the end you have a route that refuses calls without a valid key, and optionally an OpenAI-compatible endpoint. Words used here: [middleware](/start/concepts/#middleware), [tenant](/start/concepts/#tenant).

The API gateway is in every release build and on by default. Switch it off with `"modules": {"api_gateway": {"enabled": false}}`.

The AI gateway is a preview. It is not in the beta binaries and images: see [the last section of this page](#preview-ai-gateway-not-in-the-beta-builds).

## API gateway

### The parts

| Word | Meaning |
|---|---|
| Consumer | Someone who calls your API: a team, a customer, a service. It has an `id`, a `name`, keys, and optionally limits. |
| API key | A secret the consumer sends with each call. A key looks like `pgk_<id>_<secret>`: a 16-character hex id and a 64-character hex secret. |
| Scope | A permission written on a key (`orders:read`). A route can require scopes. |
| Quota | A cap on requests per minute, hour, day or month. |

The configuration never holds a key. It holds `sha256:` followed by the SHA-256 of the whole key, so a leaked configuration does not leak keys.

### Make a key

```bash
ID=$(openssl rand -hex 8); SECRET=$(openssl rand -hex 32)
KEY="pgk_${ID}_${SECRET}"
printf '%s' "$KEY" | sha256sum        # the hash goes in the document, after "sha256:"
echo "$ID"                            # the id goes in the document
echo "$KEY"                           # give this to the caller; it cannot be shown again
```

The panel can also issue keys (API gateway, Consumers) and shows the key once.

### A complete example

The id and hash below are **placeholders**: they have the right format but belong to no real key. Replace both with the values from your own key, or anyone who reads this page could call your API.

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{"id": "api", "tenant": "me", "targets": [{"address": "127.0.0.1:9000"}]}],
  "api_gateway": {
    "consumers": [{
      "id": "team-a", "name": "Team A",
      "api_keys": [{"id": "0123456789abcdef", "hash": "sha256:6075ccb9a603ace1e8c502ecc98b8d3a254a3e3acf197a7bedcfe9e4afae229a", "scopes": ["orders:read"]}],
      "rate_limit": {"average": 10, "burst": 20}
    }]
  },
  "routes": [{
    "id": "api", "tenant": "me", "listeners": ["web"], "hosts": ["api.example.com"],
    "middlewares": {"api_key": {"scopes": ["orders:read"], "consumer_header": "X-Consumer-Id"}},
    "action": {"type": "forward", "upstream": "api"}
  }]
}
```

What this does: only callers with a valid key that carries the scope `orders:read` reach your application. The gateway adds the header `X-Consumer-Id: team-a` so your application knows who called, and removes any copy of that header the caller sent. Team A may make 10 requests per second with bursts of 20.

Check it, then try it. The placeholder key for this example is `pgk_0123456789abcdef_` followed by 64 zeros:

```bash
ployrix-gateway --check-config gateway.json
curl -si -H 'Host: api.example.com' http://localhost/
curl -si -H 'Host: api.example.com' -H 'X-API-Key: pgk_0123456789abcdef_0000000000000000000000000000000000000000000000000000000000000000' http://localhost/
```

Expected output, first lines (the second call passes the key check; here the backend at port 9000 is not running, so the answer is `503`):

```text
gateway.json: ok (1 listeners, 1 routes, 1 upstreams, 0 certificates)
HTTP/1.1 401 Unauthorized
www-authenticate: Bearer realm="api"
HTTP/1.1 503 Service Unavailable
```

Callers send `Authorization: Bearer <key>` or `X-API-Key: <key>` (not both).

### Consumer fields

| Field | Default | Meaning and limits | If set badly |
|---|---|---|---|
| `id` | required | 1 to 128 of `a-z 0-9 . _ -`. Sent upstream. | Upper case is refused. |
| `name` | required | 1 to 128 characters. | |
| `tenant` | none | A consumer with a tenant is accepted only on routes of that tenant. | Without it, the consumer is accepted on any route that uses `api_key` or `jwt`. |
| `enabled` | `true` | `false` refuses every key and token of the consumer. | Use it to cut a caller off at once. |
| `api_keys` | `[]` | At most 16 per consumer. Key ids are unique across consumers. | |
| `quota` | none | `per_minute`, `per_hour`, `per_day`, `per_month` (1 to 10^12). | Over the quota the caller gets `429`. |
| `rate_limit` | none | `average`, `burst`, `period_seconds`, as in [Rate-limit a route](/guides/rate-limit/). | |

Key fields: `id` (16 hex), `hash` (`sha256:` and 64 hex), `scopes` (at most 32), `label`, `expires_at` (Unix seconds; the key is refused from then), `revoked` (`true` refuses the key) and `quota`. To rotate a key, add the new one, move the caller, then set `revoked` on the old one.

### The route's `api_key` middleware

| Field | Default | Meaning | If set badly |
|---|---|---|---|
| `header` | none | Read the key only from this header. | Callers using the standard headers get `401`. |
| `query_parameter` | off | Also accept the key as a query parameter. | Keys end up in browser history and other logs. Leave it off. |
| `scopes` | `[]` | Every one must be on the key. | A key without the scope gets `403`. |
| `consumer_header` | none | Send the consumer id upstream in this header. | |

### Other ways to prove who you are

- **JWT** (`jwt` middleware with `jwt_providers`): the caller sends a signed token from your identity provider. The gateway checks the signature with the provider's public keys (JWKS), the issuer, the audience and the expiry. Only asymmetric algorithms are accepted (`RS256` by default; no HMAC, no `none`).
- **Token introspection** (`introspection`): the gateway asks an identity provider whether a token is active.
- **OpenID Connect** (`oidc`): the gateway signs in browser users through your identity provider.
- **LDAP** (`ldap`): visitors use the name and password of your own directory.
- **Quotas per route** (`quota`): counted per caller on that route.

A route may use only one of `api_key`, `jwt`, `introspection`, `oidc` and `ldap`, and not together with `basic_auth` or `cache`. The action must be `forward` or `php`. Fields and examples: [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#11b-api_gateway).

### Sign visitors in through your identity provider

With `oidc`, a visitor without a session is sent to your provider (Keycloak, Microsoft Entra ID, Google, Okta, Auth0, Authentik or another one that speaks OpenID Connect) and comes back signed in. Your application needs no code for it. In the panel: **API Gateway → Identity providers → OIDC clients**, then choose the client on the route.

```yaml
api_gateway:
  oidc_clients:
    - id: staff
      issuer: https://login.example.com/realms/main
      client_id: gateway
      client_secret_file: /srv/ployrix-gateway/secrets/oidc-secret
      scopes: [openid, email]
      groups_claim: groups
      post_logout_path: /bye
routes:
  - id: intranet
    hosts: [intranet.example.com]
    listeners: [websecure]
    middlewares:
      oidc:
        client: staff
        groups: [staff, admins]
        email_header: X-User-Email
        groups_header: X-User-Groups
    action: {type: forward, upstream: intranet}
```

At the provider, register `https://intranet.example.com/_oidc/callback` as the redirect address. If you set `post_logout_path`, register `https://intranet.example.com/bye` as the address after a logout too.

- **Groups:** a user in none of the listed groups gets `403`. Names must match exactly; Keycloak writes group paths with a leading `/`. Keycloak roles are under `realm_access.roles`: put that in `groups_claim`. The provider must put the groups into the ID token.
- **Users who leave:** the gateway asks the provider again while a session lasts, at least every hour, if the provider gives it a refresh token. Entra ID, Okta, Auth0 and Authentik do so when `scopes` has `offline_access`. Without a refresh token, a disabled user keeps the session until `session_seconds` (8 hours) end.
- **Logout:** `<form method="post" action="/_oidc/logout"><button>Log out</button></form>` ends the session here and at the provider.
- **Several gateways or a restart:** sessions are in one gateway's memory. On another node the browser goes to the provider and, as it is still signed in there, comes straight back. A form sent to a node that does not know the session gets `401`, so let the load balancer keep a visitor on one node.

### Let visitors in with the password of your directory

With `ldap`, the browser asks for a name and a password and the gateway checks them in your directory (OpenLDAP, Active Directory and others; it has been tried with OpenLDAP so far). In the panel: **API Gateway → Identity providers → LDAP directories**, then choose the directory on the route.

```yaml
api_gateway:
  ldap_directories:
    - id: corp
      urls: ["ldaps://dc1.example.com", "ldaps://dc2.example.com"]
      bind_dn: cn=gateway,ou=services,dc=example,dc=com
      bind_password_file: /srv/ployrix-gateway/secrets/ldap-password
      base_dn: ou=people,dc=example,dc=com
routes:
  - id: wiki
    hosts: [wiki.example.com]
    listeners: [websecure]
    middlewares:
      ldap:
        directory: corp
        groups: [ops]
        user_header: X-User
        email_header: X-User-Email
    action: {type: forward, upstream: wiki}
```

For Active Directory add two lines to the directory, or press **Fill in for Active Directory**:

```yaml
      user_filter: (sAMAccountName={user})
      user_attribute: sAMAccountName
```

- **Without an account:** `user_dn: "{user}@corp.example.com"` instead of `bind_dn` and its password tries the visitor's own name and password directly.
- **Encryption:** use `ldaps://`, or `ldap://`, which the gateway encrypts with StartTLS first. With a CA of your own, name it in `ca_bundle`. The server needs a certificate issued by that CA; the CA's own certificate does not work.
- **Groups:** `ops` means any group of that name. If different parts of your directory have groups of the same name, write the whole entry: `cn=ops,ou=groups,dc=example,dc=com`. A directory that does not keep the groups with the user (OpenLDAP without the `memberof` overlay) needs `group_base_dn`.
- **Wrong passwords:** after ten in five minutes the address is refused for fifteen, on every route that uses the directory. Change the numbers with `login_guard`.
- **Users who leave:** a right password is remembered for `cache_seconds` (60). A disabled user can get in that much longer.

### Answers

| Answer | Meaning |
|---|---|
| `401` with `WWW-Authenticate: Bearer realm="api"` | No key, or a wrong, expired or revoked one. |
| `401` with `WWW-Authenticate: Basic realm="restricted"` | No name and password, or wrong ones (`ldap`). |
| `403` | The key is valid but lacks a required scope, the user is in none of the route's groups, or the consumer is disabled. |
| `429` | A rate limit or quota is used up. |
| `503` with `Retry-After: 30` | JWT keys, the introspection endpoint or the LDAP directory are not available. |

A refused request never reaches your application.

## Preview: AI gateway (not in the beta builds)

:::caution[Preview: not in the beta builds]
The release binaries and images do not contain the AI gateway. They refuse a configuration with `ai_gateway`, a route with the `ai` action or `"modules": {"ai_gateway": {"enabled": true}}`, and say: ``the AI gateway is not included in this build (preview; build with the `ai-gateway` feature)``. The admin panel shows no AI Gateway pages.

That refusal is for new writes. A configuration that is already stored, by an earlier build that had the AI gateway, still starts after an upgrade: the gateway serves every other route and leaves out the `ai_gateway` section, the action of each `ai` route and the module's switch. An `ai` route stays where it is, with its hosts, matchers and access rules (`ip_allowlist`, `countries`, `basic_auth`, `login_guard`, ...), and answers `503` ("this route needs a module that is not in this build") to the clients those rules let through, so its requests never reach a broader route of the same host or another tenant's catch-all, and a client the rules refused before is refused the same way. API keys and other API authentication cannot stay on it. It says so loudly: an error line in the log for each part, a `left_out` list in `GET /status` and `GET /modules` (where the module's health is `degraded`), a callout on the panel's Overview and Configuration pages and a note on every node (nothing is sent to the nodes meanwhile). The stored document is not changed, so a build with the feature serves all of it again.

The installer's `upgrade` rolls such an upgrade back unless you pass `--accept-left-out`. While those parts are in the running configuration every edit is refused; `ployrix-gateway config remove-unavailable --dry-run` lists them and `--yes` removes the section and the switch as a new version ("Remove unavailable parts…" in the panel). Removing the switch takes an owner or an administrator, with a token that has `config_write` and `settings`. Each `ai` route stays and answers `503` with no body, behind the same access rules: delete it yourself if you want its requests to go to another route. The old version stays in the history, and `config rollback` to it on a build with the AI gateway brings them back.

Everything in this section, the example included, needs a build from source with the feature:

```bash
cargo build --release --features ployrix-gateway/ai-gateway,ployrix-gateway-admin/ai-gateway
```
:::

The AI gateway gives callers one OpenAI-compatible API over OpenAI, Anthropic, Gemini, Ollama and any OpenAI-compatible server. It has model aliases, weighted routing, fallbacks, token accounting, budgets and cost estimates. It builds on the API gateway: callers are consumers, and the route must have API authentication. An open AI endpoint would spend your money for anyone, so the document is refused without it.

### The parts

| Word | Meaning |
|---|---|
| Provider | A service that runs models: an `id`, a `kind` (`openai`, `anthropic`, `gemini`, `ollama`, `openai_compatible`) and a key file. |
| Model | The name your callers use (`chat`). It maps to one or more provider models (targets), with weights and fallbacks. |
| Budget | A cap on spend or tokens per consumer, key or tenant. |

### A complete example

This example uses a local Ollama server, so it needs no key file. The key id and hash are the same placeholders as above: replace them.

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "api_gateway": {
    "consumers": [{
      "id": "team-a", "name": "Team A",
      "api_keys": [{"id": "0123456789abcdef", "hash": "sha256:6075ccb9a603ace1e8c502ecc98b8d3a254a3e3acf197a7bedcfe9e4afae229a"}]
    }]
  },
  "ai_gateway": {
    "providers": [{"id": "local", "kind": "ollama", "allow_private_addresses": true}],
    "models": [{
      "name": "chat", "capabilities": ["chat", "streaming"],
      "targets": [{"provider": "local", "model": "llama3.1:8b"}]
    }],
    "budgets": [{"id": "team-a-day", "scope": "consumer", "subject": "team-a", "daily_tokens": 2000000}]
  },
  "routes": [{
    "id": "llm", "tenant": "me", "listeners": ["web"], "hosts": ["llm.example.com"],
    "middlewares": {"api_key": {}},
    "action": {"type": "ai"}
  }]
}
```

What this does: callers use `http://llm.example.com/v1` like an OpenAI endpoint. The model name `chat` is served by Ollama's `llama3.1:8b`. Team A may use 2,000,000 tokens a day. Try the model list:

```bash
curl -s -H 'Host: llm.example.com' -H 'Authorization: Bearer pgk_0123456789abcdef_0000000000000000000000000000000000000000000000000000000000000000' http://localhost/v1/models
```

```text
{"data":[{"created":0,"id":"chat","object":"model","owned_by":"ployrix-gateway"}],"object":"list"}
```

Without a key the answer is `401`. A model name that does not exist gives `404` with `model_not_found`. When the provider cannot be reached, a chat call gives `502` with `provider_unreachable`.

The gateway serves `POST /chat/completions`, `POST /embeddings`, `GET /models` and `GET /models/{name}` under the route's prefix, with or without `/v1`. Any OpenAI SDK works with `base_url` set to `https://llm.example.com/v1`.

### Provider fields

| Field | Default | Meaning | If set badly |
|---|---|---|---|
| `id` | required | Letters, digits, `-`, `_`, `.`. | |
| `kind` | required | `openai`, `anthropic`, `gemini`, `ollama` or `openai_compatible`. | |
| `base_url` | per kind | Required for `openai_compatible`. `https://`, or `http://` only with `allow_private_addresses`. | |
| `api_key_file` | none | Required for `openai`, `anthropic`, `gemini`. An absolute path to a regular file with mode `0600` or `0400`, at most 4 KiB. Re-read every 60 s, so a rotation needs no reload. | Keys are never put in the document. A group-readable file is refused. |
| `allow_private_addresses` | `false` | Needed for loopback and LAN addresses (Ollama, vLLM). | Without it a provider on `127.0.0.1` is refused. |
| `connect_timeout_ms` | `5000` | 100 to 60,000. | |
| `first_byte_timeout_ms` | `120000` | Until the answer's headers. | |
| `max_concurrency` | `64` | Calls in flight. A full provider is skipped (fallback) or answers `503`. | |

### Models, fallbacks, budgets

- A model has up to 8 `targets`, each with a `weight` (1 to 1000) for weighted round robin, and up to 4 `fallbacks` (other model names) tried in order when every target failed before anything billable happened.
- `capabilities` (`chat`, `embeddings`, `tools`, `vision`, `streaming`, `json`): a request using one the model lacks is refused with `400`.
- `pricing` gives prices per million tokens, so the gateway can estimate costs. Costs are estimates, never invoices. `currency` (default `USD`) names the unit.
- A budget has a `scope` (`consumer`, `key`, `tenant`), a `subject`, and `daily_tokens`, `monthly_spend` and similar caps. Spend is saved in the state directory so a restart does not reset it.
- A request field the gateway cannot carry to a provider is refused with `400` and listed. It is never silently dropped. See [AI_COMPATIBILITY.md](https://github.com/ployrix/gateway/blob/main/docs/AI_COMPATIBILITY.md).

:::caution
Prompts and answers are never stored or logged. Each call writes one log line with ids and token counts only. Provider keys stay in files, never in the document, and are shown to owners only.
:::

## If it does not work

| Symptom | Likely cause |
|---|---|
| The document is refused: the `ai` action needs API authentication | Add `"api_key": {}` (or `jwt`, `introspection`, `oidc`, `ldap`) to the route's middlewares. |
| `ai_gateway.providers[0].ca_bundle: system roots: ... No CA certificates were loaded` | The machine has no CA certificates (a bare container). Install them, or set `ca_bundle` for the provider. |
| `401` with a key that looks right | The hash was made from something other than the whole key (`pgk_<id>_<secret>`), or the id does not match. |
| `502` `provider_unreachable` | The provider's address, key or network. Check `allow_private_addresses` for local ones. |
| The AI gateway is missing | Release builds do not include it (preview): it needs a build from source with the `ai-gateway` feature. If the API gateway is missing too, the build was made with `--no-default-features` and without `api-gateway`; every release build has it. |

## Next

- [Rate-limit a route](/guides/rate-limit/)
- [Security settings](/configure/security/)
