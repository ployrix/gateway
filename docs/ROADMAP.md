# Roadmap

Everything stays free, Apache-2.0 and self-hosted, with no mandatory external service and no dependency on the Ployrix platform: the gateway keeps building and running on its own.

## Planned order

The long-term roadmap below is built in this order. A release does not wait for every module.

| # | Step | Status |
|---|---|---|
| 1 | Performance of the plain proxy path (rounds 1–3: own HTTP/1.1 upstream pool, cheaper hot path, profiling mode; about 43k req/s and 42 µs CPU per request on the reference VPS) | done |
| 2 | P0 module system: typed registry, enable/disable through the versioned configuration, refusal to disable a module the configuration or the process still uses, capability discovery, health, runtime footprint, admin API for the panel | done, with the panel screen (Settings, Modules) |
| 3 | API Gateway: JWT/JWKS, API keys, OAuth 2.0/OIDC, consumers, quotas, per-consumer rate limits, API analytics | done: consumers, API keys, JWT with JWKS, panel API; then OIDC discovery, RFC 7662 introspection, browser OIDC login with PKCE, quotas per consumer/key/route with persistence, rate limits by consumer/key/subject, analytics, panel API (ADR G0011); panel screens (providers, consumers, analytics); next: OpenAPI import, request schema validation, developer portal |
| 4 | Thin AI Gateway: OpenAI, Anthropic, Gemini, Ollama, OpenAI-compatible; one endpoint, model routing, fallback, token accounting, budgets, cost analysis. No semantic cache. | first version done (ADR G0012) as a preview: not in the beta binaries and images, built in with the cargo feature `ai-gateway`, panel screens included; notifications and more providers open |
| 5 | WAF: reuse Ployrix's existing WAF (Coraza + OWASP CRS) and malware scanner; no new, unverified engine (ADR G0009) | backend built (2026-12-13): shared crate `crates/waf`, per-route `waf` policy compiled into the hop, admin control and panel API, standalone Compose/systemd; panel screens (status, policies, events, endpoint) done; CRS conformance run not yet |
| 6 | Cluster: reuse Ployrix's agent, mTLS and control plane; no second distributed system; standalone nodes keep serving their last known good document (ADR G0010) | first part built: remote nodes fed every applied version over mutual TLS (ADR G0013); shared certificate state and rolling software updates not built |
| 7 | MCP Gateway | later |

Performance gate for every step: `scripts/bench.sh` against the round-3 baseline (BENCHMARKS.md). A disabled module must cost nothing measurable on the plain proxy path.

## Done

- **Foundation (2026-12-09):** separate workspace, research and library audit, Traefik integration audit, architecture, threat model, ADRs, provider seam in Ployrix, benchmark harness.
- **Proxy MVP (2026-12-09):** HTTP/HTTPS listeners, host and path routing, SNI certificates, WebSocket, weighted round robin, active health checks, access log, Prometheus, atomic reload with last known good, admin API, graceful drain, image.
- **Ployrix integration (2026-12-10):** name targets resolved by the control path, readback, header and method conditions, the `PloyrixGateway` provider, middlewares, ACME HTTP-01/DNS-01, least connections, consistent hash, passive health, Traefik-compatible access log, reconciliation, shadow mode beside Traefik.
- **Security and reliability (2026-12-09):** trusted proxies and PROXY v1/v2, per-client limits, slow-body guard, failure and header-injection tests, fuzz targets, WAF hop to Ployrix's Coraza container, post-quantum feature, soak.
- **Hosting and cache (2026-12-10):** static files, PHP-FPM, compression, memory and disk cache (SWR/SIE, coalescing, purges, presets, warm-up), login guard.
- **Kubernetes, several nodes, HTTP/3 (2026-12-10):** Gateway API controller, TCP and TLS passthrough, HTTP/3, ACME challenge peers and certificate export, OpenTelemetry traces.
- **Standalone release (2026-12-10):** documentation, packaging, signed releases, upgrade path, admin panel as a separate process (ADR G0008), installer.

Details and evidence: IMPLEMENTATION_STATUS.md and CHANGELOG.md.

## Not planned

- Semantic caching of AI requests (see Part IV §13 for the conditions if it is ever built).
- A new, unverified WAF engine: the WAF reuses Coraza + OWASP CRS (ADR G0009).
- A second distributed system or a new consensus algorithm for clusters (ADR G0010).
- Native plugin execution.

## Long-term roadmap

Status of each item, from reading the code (2026-12-13):
**have** = implemented and tested in the gateway; **partial** = part of it exists (the missing part is named); **missing** = not in the gateway. "Ployrix" means the capability exists in the Ployrix platform, not in the standalone gateway.

Competitive targets: NGINX (performance), Traefik Proxy (routing, discovery), Traefik Hub (enterprise gateway), Kong (API management), Cloudflare (security, visibility), LiteLLM (AI gateway). Constraints: free, Apache-2.0, no licence restrictions, subscriptions, activation servers or required cloud services; one product, not a set of disconnected applications.

Engineering rules: inspect before building; extend instead of duplicating; reuse the Rust architecture, admin API, authentication, configuration engine, storage, frontend and design system; keep backwards compatibility; measure before architectural changes; keep a feature inventory, dependency graph and threat model.

### Part I — Modular gateway architecture

**3. Capability modules** (registry: `crates/config/src/modules.rs`; CONFIGURATION.md, "Modules")

| Module | Status |
|---|---|
| Core reverse proxy | have (always on) |
| Load balancing | have: round robin, least connections, consistent hash, sticky cookies, less for slow and failing targets, slow start, active and passive health, fallback upstream |
| HTTP caching | have: memory and disk tiers, SWR/SIE, purges, warm-up (feature `cache`) |
| API Gateway | partial: consumers, API keys, JWT/JWKS with OIDC discovery, token introspection, browser OIDC login, LDAP sign-in (ADR G0022), quotas, per-consumer/key/subject rate limits, analytics (ADR G0011); panel screens; OpenAPI import, schema validation and developer portal missing |
| Web Application Firewall | have as an optional hop: per-route policies to a Coraza + CRS endpoint that runs beside the gateway, with panel screens (ADR G0009) |
| Advanced authentication | partial: basic auth (bcrypt), login guard, API keys, JWT, token introspection and browser OIDC login and LDAP passwords (api_gateway module), forward authentication |
| AI Gateway | partial, preview (not in the beta binaries and images; cargo feature `ai-gateway`, off by default): one OpenAI-compatible endpoint over OpenAI, Anthropic, Gemini, Ollama and compatible servers; aliases, weights, capability-checked fallbacks, token accounting, budgets with reservations, versioned prices, usage analytics, panel screens (ADR G0012); Responses API, more providers, governance missing |
| MCP Gateway | missing (step 7) |
| Service discovery | have: DNS names, Docker, Swarm, Consul, Nomad, Kubernetes Gateway API and Ingress |
| Distributed gateway cluster | partial: ACME challenge peers, certificate export, node id; remote nodes over mutual TLS (ADR G0013); distribution by a control plane (ADR G0010) |
| Observability | have: Prometheus, JSON and Traefik-format access log, OpenTelemetry traces (feature `otel`) |
| Request debugging | have: live requests with the reason of every refusal (ADR G0023), the inspector for which route and middlewares a request would get, request ids in error pages and logs |
| Administration | have: admin API; separate panel process with accounts, MFA, passkeys, RBAC, audit, versions, backups |

What every module supports:
- independent activation and deactivation — P0 (`modules` in the document, applied like any other change);
- configuration validation — P0 (unknown modules, required modules, unavailable modules, users of a disabled module, dependencies);
- capability discovery — P0 (`GET /modules` on the gateway, `GET /api/v1/modules` in the panel);
- health reporting — P0 (per module, from runtime state);
- resource usage — partial: live footprint per module (tasks, clients, storage); CPU and memory per module are not measured;
- version compatibility — partial: each module reports its version and build feature; there are no separately versioned modules;
- documentation — P0 (a docs link per module); automated tests — P0 for the registry and every gated module.

Cargo features vs runtime modules vs isolated workers — evaluated: Cargo features keep compile-time weight (unchanged), the runtime layer decides what runs, the panel stays a separate process (ADR G0008); no microservice where a module suffices; no native plugin execution. The default proxy stays light; disabled modules start no workers, clients or storage (P0, asserted by tests).

**4. Installation profiles** — partial: the installer has three modes (panel, headless, managed by Ployrix), interactive and unattended (`--answers`), for the Linux binary with systemd; a Docker image and Compose examples exist. Missing: the profiles Minimal Reverse Proxy, Web Hosting Gateway, API Gateway, Security Gateway, AI Gateway, MCP Gateway, Multi-Node Cluster and Full Gateway, and per-module choices in the installer. Enabling a capability later without reinstalling: P0 through `modules`, for modules compiled into the build.

### Part II — Professional API gateway

**5. API management** (step 3)
- API services and endpoints, versioning, OpenAPI import — missing.
- Consumers and applications, API key generation, scoped credentials, expiry and rotation — have for consumers (keys issued by the panel, stored hashed, scopes, expiry, rotation with overlap, revocation); applications missing.
- Per-consumer quotas — have, local (per consumer, key and route; minute/hour/day/month; day and month counters persisted; ADR G0011) and over all gateways of a panel (ADR G0020). Per-endpoint rate limiting — have (per route by address, consumer, key or subject; per consumer on every route).
- Request and response transformations — partial (path rewrites, headers set, added and removed; no body transformations). Header transformations — have.
- Request schema validation, response schema validation — missing.
- Request size limits — have (`limits.max_request_body_bytes`, header count). CORS policies — have (ADR G0015).
- API usage and error analytics — have (per route, consumer and key: status classes, latency percentiles, top errors, last hour and day in memory; admin and panel API; Prometheus with an opt-in consumer label). Long-term storage — missing.
- Deprecation management — missing. Endpoint health monitoring — have (active and passive health per upstream).
- Developer portal (documentation, interactive OpenAPI, credentials, usage, authentication instructions, code examples, versions; optional and separately configured) — missing.

**6. Advanced authentication and authorization**
- JWT, JWKS caching, API keys — have (ADR G0011). JWKS discovery from OIDC metadata, token introspection (RFC 7662), OpenID Connect login for browsers (authorization code with PKCE) with token refresh and RP-initiated logout at the provider — have. Back-channel logout — missing (a refresh notices a logout there within the access token's lifetime).
- LDAP (OpenLDAP, Active Directory) — have (ADR G0022); tried against OpenLDAP, not against Active Directory yet. HMAC request signing, Open Policy Agent — missing. External authorization — have over HTTP (`forward_auth`), not over gRPC.
- Mutual TLS client authentication — have, per route (ADR G0016), with revocation lists from the document; they are not fetched, and there is no OCSP.
- Role-based access control — have for the panel; for routes by group (at the end of this line). Tenant-specific permissions — partial (tenants own hosts and upstreams). Route-specific access policies — partial (IP allow list, countries, basic auth). Group-based authorization — have for OIDC logins and LDAP (`middlewares.oidc.groups`, `middlewares.ldap.groups`).
- Identity providers (Keycloak, Authentik, Authelia, Microsoft Entra ID, other OIDC) — have through OpenID Connect discovery; not tried against each of them yet.
- Checks of issuer, audience, expiry, allowed algorithms and signatures of tokens — have; no custom cryptography. A token used twice (`jti`) is not looked for — missing.
- Authentication policy builder in the panel; reusable policies attached to routes, APIs and tenants — missing.

### Part III — Native security gateway

**7. WAF** — have as an optional hop beside the gateway (ADR G0009): Ployrix's Coraza + OWASP CRS 4.25.2 engine, not a new one, with per-route policies and panel screens. The engine's own list: Detection of SQL injection, XSS, path traversal, LFI/RFI, malicious patterns, protocol anomalies, suspicious headers, body abuse, bots and known vulnerable endpoints; detection-only and blocking modes, rule groups, custom rules, exclusions, per-route and per-tenant policies, inspection limits, severity, anomaly scoring, rule versions, false-positive investigation, rule updates: these are the WAF's (CRS plus typed exclusions); the gateway itself inspects nothing. No claim of full CRS compatibility without conformance tests.

**8. Advanced traffic protection**
- IP allow and deny lists — have; CIDR policies — have.
- Country filtering — have (MaxMind DB format; monthly DB-IP updates in the panel). ASN filtering — have (route middleware and gateway-wide; monthly DB-IP updates in the panel). IP reputation — partial (Spamhaus DROP and own lists by file or `https://`; no scoring of single visitors).
- User-agent policies — have through a route with a `headers` condition (`"regex": "(?i)bot"`) that answers `403`; no kept list of known clients. Login brute-force protection — have (login guard).
- Connection limits, request rate limits, concurrent requests per client, bursts — have. Slow HTTP attacks — have (header deadline; body idle, rate and total deadlines).
- Body size, header count and size, timeouts, bounded resources — have.
- Real client address only from configured trusted proxies — have. Stated that application-layer protection does not replace volumetric DDoS mitigation — have (THREAT_MODEL T16).

**9. Security operations dashboard** — missing: blocked totals and their history, WAF matches and top rules, rate-limit violations, authentication failures, suspicious clients, affected routes, policy status, TLS posture, incidents, drill-down per request, acknowledgement, filters, sanitized export, exclusions, audit history. Only real runtime events may feed it.

### Part IV — Ployrix AI gateway (step 4, thin)

**10. Providers and unified API** — partial (ADR G0012; AI_COMPATIBILITY.md): OpenAI, Anthropic (translated), Gemini (translated), Ollama and OpenAI-compatible behind chat completions (streaming, tools, images), embeddings and models; unsupported parameters refused and listed, never dropped; tool calls unchanged; a stable adapter interface. Missing: Responses API, native passthrough paths, audio and images, `n > 1` on translated providers, the later providers. First OpenAI, Anthropic, Gemini, Ollama, OpenAI-compatible; later Azure OpenAI, AWS Bedrock, Mistral, Groq, DeepSeek, OpenRouter, vLLM, custom. Chat completions, Responses API where practical, embeddings, streaming, tool calling, structured outputs, multimodal requests, provider-specific capabilities; no silent removal of parameters or changes to tool calls; documented differences; a stable adapter interface.

**11. Model routing** — partial: aliases, weighted round robin, capability-checked fallback chains, passive provider health, timeouts, concurrency limits, tenant-scoped models; fallback only before anything billable, never after a stream started; client disconnects close the provider call. Missing: cost-, latency-aware and regional routing, circuit breakers beyond passive health. Planned list: provider and model routing, weighted distribution, fallback models, provider health checks, timeouts, circuit breakers (the upstream passive health can be reused), cost-, latency- and capability-aware routing, tenant routing, regional restrictions. Never a silent switch to a materially different model; no duplicate billable requests on retry or fallback; correct streaming cancellation and client disconnects.

**12. Usage and budgets** — partial: provider-reported prompt, completion, cached and reasoning tokens (streamed usage requested), labelled estimates, usage by model, provider, upstream model, consumer, key and tenant (24h/7d/30d/total), daily and monthly spend and token budgets per consumer, key and tenant with concurrency-safe reservations, persisted; versioned price tables; costs shown as estimates. Missing: request quotas per model, notifications, other exhaustion policies, cluster-wide budgets. Planned list: input, output, cached and reasoning tokens; requests; usage by model, provider, user, tenant and API key; estimated cost; daily and monthly limits; token and request quotas; notifications; exhaustion policies. Provider-reported usage first, estimates labelled as such; pricing tables with version history; never estimates presented as invoices; concurrency-safe reservations; documented billing uncertainty.

**13. AI caching** — missing. Exact-match caching may come later; semantic caching is not planned (if ever built: off by default, tenant-isolated, never for personalised, sensitive, tool-dependent or non-deterministic requests, optional external or self-hosted vector store).

**14. AI security and governance** — missing: redaction, personal-data detection, key-leak prevention, input and output restrictions, prompt size limits, model allow lists, provider restrictions, content policies, prompt-injection risk signals (risk reduction, not protection), tool-call restrictions, audit trail. Full prompts and responses not stored by default; privacy-first logs with retention.

**15. AI admin panel** — partial: panel API for providers (owner-only, key files), models, pricing, budgets, usage, budgets state, provider state and a free connection test (model listing); screens missing. Planned: overview (requests, tokens, estimated spend, latency, time to first token, errors, providers, models, cache savings), providers (sealed credentials, connection test, health, model discovery), models (registry, aliases, capabilities, pricing, routing rules, fallback chains), consumers (applications, users, tenants, keys, budgets, quotas), analytics, a playground marked as billable; integrated with the gateway's observability and audit.

### Part V — Ployrix MCP gateway (step 7)

**16. Architecture** — missing: current MCP specification, Streamable HTTP and legacy SSE, server registration, discovery and catalog, tool, resource and prompt discovery, sessions, capability and version negotiation, secure upstreams, pooling, timeouts, cancellation, streaming, health; an optional aggregated endpoint with namespaced tool names.

**17. Access control** — missing: permissions per server, tool, resource, prompt, agent identity, user, application and tenant; OAuth, scoped credentials, per-tool rate limits, allow and deny lists, sensitive-operation policies, approvals where the protocol allows, execution limits, parameter schema validation. No unauthenticated tool execution; tool descriptions, responses and resources treated as untrusted; confused deputy, token passthrough, SSRF, session hijacking and cross-tenant access prevented; local stdio servers isolated and configured by an administrator only; never commands from remote clients.

**18. MCP admin panel** — missing: overview, server registry, tool and resource catalogs, clients, agent identities, policies, sessions, execution history, security events, analytics, configuration; per server: status, tools, protocol version, sessions, counts, latency, errors, recent executions, policies; controlled tool testing that marks side effects and asks before destructive calls; Request Inspector and audit integration.

### Part VI — Distributed gateway cluster (step 6, ADR G0010)

**19. Several nodes** — partial. Have: standalone mode; several nodes fed the same document by a control plane through the admin API; `--node-id` in status; revision tracking (the document's `revision` in `/status`); last known good document on every node; Kubernetes replicas with a disruption budget. In Ployrix: enrollment with single-use tokens, one identity per node, pinned CA and mutual TLS, health, typed commands. Missing in the gateway: environments, regions and several clusters, draining a node, rolling configuration and software updates, cluster-wide alerts, central observability. Consensus: none needed for whole-document distribution (ADR G0010); no new consensus algorithm; no mandatory infrastructure for standalone use; consistency and partition behaviour documented in the ADR.

**20. Distributed Let's Encrypt** — partial: HTTP-01 challenge peers (any node answers), certificate export for the control plane to copy, DNS-01 with wildcards, TLS-ALPN-01 on a single node, expiry metrics and status. Missing: shared certificate state and leader-based issuance without a control plane, coordinated renewals, keys encrypted at rest (files are 0600 today), a certificate inventory screen. Alerts for certificates that run out or cannot be issued — have. Keys never appear in logs; the export endpoint needs the admin token and is off when the cluster module is disabled.

**21. Distributed rate limiting** — have for limits by address, consumer, API key and subject, and for quotas: counted over all gateways of a panel, each on its own when the panel is away (ADR G0020). Missing: AI tokens and budgets, MCP tools, Kubernetes replicas (no panel there).

**22. Cluster dashboard** — missing: nodes by health, versions, revisions and drift, requests and connections per node, regions, CPU and memory, certificates, incidents, interactive topology, node actions.

### Part VII — Service discovery and secrets

**23. Discovery** — have: Docker, Swarm, Consul, Nomad, Kubernetes Gateway API and Ingress, DNS names, file configuration; label-based configuration, provider status (`GET /providers`), reconciliation, source attribution, conflict detection (file routes win, then the oldest service), disappearing workloads handled, explicit exposure (`ployrix.gateway.enable`, host allow list), read-only Docker access. Missing: AWS ECS, ELB, AWS service discovery, Nutanix Prism Central; a provider screen in the panel.

**24. Secrets** — partial: file-based secrets (DNS provider and catalog tokens, certificate keys) and sealed secrets in the panel's store (SMTP password). Missing: secret references in the document, environment-variable references, Vault and OpenBao, Kubernetes and Docker secrets, AWS Secrets Manager, rotation, versions, access history, reference validation, expiry notifications, provider monitoring. No plaintext secrets in exports, logs or diffs today (the panel redacts basic-auth hashes for readers).

### Part VIII — Debugging and observability

**25. Request–response debugger** — partial. Have: live requests with route, target, cache state, time to the answer and the reason of a refusal. Missing: request and response metadata, sanitized headers, route-match explanation, middleware timeline, WAF, authentication, rate-limit and cache decisions, upstream choice, retries, latency breakdown, TLS and protocol details, error classes, correlation by request id (ids exist in error pages and logs), filtered live sessions that expire; bodies off by default and, when on, restricted, bounded, redacted, short-lived, tenant-isolated and audited; never automatic replay.

**26. Unified observability** — partial. Have: Prometheus, OpenTelemetry traces with sampling, structured JSON logs, request ids, bounded label cardinality (labels from configuration only), a data plane unaffected by an unavailable collector, alerts by mail and webhook (gateway, applications, certificates, nodes, backups, disk). Missing: retention, aggregation, Grafana dashboards, diagnostic bundles, filters by node, cluster, tenant, consumer, AI provider and model, MCP server and tool, policy.

### Part IX — Unified admin panel

**27. Information architecture** — partial: the panel has Overview, Traffic, Routing (routes, upstreams, containers, static sites, certificates, listeners), Changes (history and rollback, gateway settings), Diagnose (live requests, Doctor, cache), the pages of the modules, Users and access (users, sessions, tokens, audit) and Settings (email, alerts, backups, system, account). The specification's groups (Overview, Traffic, API Gateway, AI Gateway, MCP Gateway, Security, Observability, Cache, Cluster, Configuration, Settings) are adopted as their modules land; menus of disabled modules are hidden with each module's `navigation` hint (P0 API); no duplicate screens for shared capabilities.

**28. Module management screen** — backend in P0 (name, description, status, health, resources, dependencies, version, configuration users, docs link, navigation; toggling through a versioned apply; a dry run that previews the impact). The screen is in the panel (Settings, Modules).

**29. Design** — partial: compact sidebar, command palette, dark and light themes, data tables, configuration diff, empty states exist. Missing: live charts beyond the overview, interactive topology, detail drawers for every resource, a keyboard navigation audit. Never fake data.

### Part X — Hardened distribution and performance

**30. Hardened images** — partial: scratch image, non-root (65532), works with a read-only root, needs only NET_BIND_SERVICE, amd64 and arm64, SBOM, Ed25519-signed release manifests, `cargo deny`, reproducible-build goals. Build provenance attestations are made by the release workflow. Missing: signed container images, a documented security update process for images, a separate hardened variant (the regular image is already minimal). No claim of zero vulnerabilities.

**31. Cryptographic compliance** — partial: rustls with aws-lc-rs (ring in a build without `post-quantum`), TLS 1.2 and 1.3, AEAD suites, documented in SECURITY.md. Missing: a FIPS 140-3 evaluation and a crypto provider abstraction for a validated module. No FIPS claim.

**32. Performance protection** — partial. The preliminary benchmark (38 199 RPS, P99 2.9 ms, 19 MiB; NGINX 48 687 RPS) was improved by rounds 1–3 to about 43k req/s at about 42 µs CPU per request on the reference VPS. Hot-path rules hold: no avoidable allocations, no control-plane calls, pooling, streaming, bounded queues, low-contention metrics, snapshots; disabled modules cost nothing (P0). Missing: a benchmark per capability (core, panel, cache, WAF, observability, AI, MCP, standalone and distributed), RSS/PSS per scenario, automated regression thresholds. Security is never traded for scores.

### Part XI — Stages

- **P0 Foundation:** repository and architecture audit (done), modular capability system (step 2), unified admin navigation (navigation hints in P0; the panel follows), safe configuration deployment (have: versioned apply with optimistic locking, rollback, last known good), advanced authentication foundation (step 3), Request Inspector (partial: route and middleware explanation), performance regression suite (partial: `scripts/bench.sh` as the gate), threat modeling (have, extended for modules).
- **P1 Enterprise gateway:** API management, WAF, access policies, consumers and credentials, hardened images, service discovery (have), secrets management, security dashboard.
- **P2 AI gateway:** adapter architecture, OpenAI, Anthropic, Gemini and Ollama, unified API, model routing, token accounting, spending controls, analytics, playground, optional caching.
- **P3 MCP gateway:** server registry, protocol compatibility, tool discovery, agent identities, authorization policies, execution audit, administration, security validation.
- **P4 Distributed infrastructure:** node enrollment, cluster management, distributed configuration, distributed ACME, multi-cluster dashboard, failure recovery, rolling deployments.
- **P5 Advanced ecosystem:** semantic caching, advanced AI governance, more cloud providers, advanced developer portal, enterprise integrations, cryptographic compliance research.

Priorities follow dependencies; critical security fixes never wait for this order.

### Part XII — Testing and delivery

Per milestone: unit, integration, property and fuzz tests (have for the gateway); HTTP protocol regression tests (have); authentication and authorization tests (have for the panel); tenant isolation tests (have); WAF conformance (missing); AI provider compatibility (missing); MCP conformance (missing); distributed failure tests (partial: K3s with several nodes); configuration rollback (have); backup restore (have, panel); load tests (have: bench, soak); frontend end-to-end and accessibility tests (partial: Vitest unit tests, browser flows by hand); dependency scans (have: `cargo deny`). Real admin workflows in a browser (Playwright or the existing tooling), dark and light screenshots, controls proven to reach the backend; nothing marked complete when only the interface exists. Each milestone records what was reused, what is new, architecture changes, tests, security findings, performance, limits and remaining work. Release artifacts are free of credentials and private files; licences and notices are kept.
