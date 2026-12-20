//! The AI Gateway module (ADR G0012): routes with the `ai` action answer
//! OpenAI's Chat Completions, Embeddings and Models API themselves, over
//! the document's providers (OpenAI, Anthropic, Gemini, Ollama, any
//! OpenAI-compatible server).
//!
//! A call: the caller (an API Gateway consumer, authenticated by the
//! route's middleware) asks for a model by name; the gateway checks the
//! model's capabilities against the request, translates it for each
//! candidate (the model's targets, then its fallbacks), reserves the most
//! it can cost on every budget that applies, and tries the candidates in
//! order — another one only while nothing billable can have happened.
//! The answer (streamed or not) is translated back, the reservation is
//! replaced by the real cost, and usage is counted.
//!
//! Never logged or stored: prompts, answers, provider keys.

pub mod budget;
pub mod provider;
pub mod sse;
pub mod translate;
pub mod usage;

use crate::api_gateway::outbound::{ConnGuard, OpenError};
use crate::client::{Body, BoxError, InBody, full};
use budget::{BudgetStore, Budgets, Price, Pricing, Reservation};
use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::BodyExt;
use ployrix_gateway_config::ai_gateway::{AiGatewaySettings, AiLimits, AiRoute, Capability};
use ployrix_gateway_config::{ConfigError, GatewayConfig};
use provider::{Dialect, Provider};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use translate::{StreamTranslator, Unsupported, Usage};

/// Calls actually sent per request at most (fallbacks included).
const MAX_ATTEMPTS: usize = 4;
/// Candidates considered per request at most.
const MAX_CANDIDATES: usize = 8;
/// Largest error answer read from a provider.
const MAX_ERROR_BODY: usize = 64 * 1024;

pub const PROVIDER_HEADER: &str = "x-ployrix-ai-provider";
pub const MODEL_HEADER: &str = "x-ployrix-ai-model";
pub const FALLBACK_HEADER: &str = "x-ployrix-ai-fallback";
pub const MAX_TOKENS_HEADER: &str = "x-ployrix-ai-max-tokens";

/// What outlives documents: spend counters, usage analytics, and the
/// providers whose settings did not change (their health, in-flight calls
/// and key cache).
#[derive(Debug, Default)]
pub struct AiShared {
    pub budgets: Arc<BudgetStore>,
    pub usage: Arc<usage::Usage>,
    providers: Mutex<HashMap<Box<str>, Arc<Provider>>>,
    runtime: Mutex<Option<Arc<AiRuntime>>>,
}

impl AiShared {
    /// Makes `rt` the live runtime (`None`: the module has nothing to run).
    pub fn commit(&self, rt: Option<&Arc<AiRuntime>>) {
        *self.providers.lock().unwrap_or_else(|e| e.into_inner()) = rt
            .map(|r| {
                r.providers
                    .iter()
                    .map(|(k, v)| (Box::from(&**k), v.clone()))
                    .collect()
            })
            .unwrap_or_default();
        *self.runtime.lock().unwrap_or_else(|e| e.into_inner()) = rt.cloned();
    }

    /// The live runtime.
    pub fn runtime(&self) -> Option<Arc<AiRuntime>> {
        self.runtime
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// `GET /ai-gateway/providers`.
    pub fn statuses(&self) -> Value {
        let mut list: Vec<Value> = self
            .providers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|p| p.status())
            .collect();
        list.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        json!({"providers": list})
    }

    /// `GET /ai-gateway/budgets`: each budget's limits and use now.
    pub fn budget_report(&self, consumer: Option<&str>) -> Value {
        let Some(rt) = self.runtime() else {
            return json!({"budgets": []});
        };
        let now = crate::api_gateway::now_unix();
        let fmt = ployrix_gateway_config::ai_gateway::format_nanos;
        let mut rows: Vec<Value> = Vec::new();
        let mut list: Vec<&Arc<budget::Budget>> = rt.budgets.all().collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        for b in list {
            if consumer.is_some_and(|c| {
                b.scope != ployrix_gateway_config::ai_gateway::BudgetScope::Consumer
                    || *b.subject != *c
            }) {
                continue;
            }
            let spec = rt.spec.budgets.iter().find(|s| *s.id == *b.id).cloned();
            let Some(spec) = spec else { continue };
            let used = self.budgets.used(b, now);
            let windows: Vec<Value> = [
                ("daily", 0, spec.daily_spend, spec.daily_tokens),
                ("monthly", 1, spec.monthly_spend, spec.monthly_tokens),
            ]
            .into_iter()
            .map(|(name, w, spend, tokens)| {
                json!({
                    "window": name,
                    "resets_at": crate::api_gateway::quota::window(2 + w, now).1,
                    "spend_limit": spend.map(|m| m.to_string()),
                    "spent": fmt(used.spent[w]),
                    "tokens_limit": tokens,
                    "tokens": used.tokens[w],
                })
            })
            .collect();
            rows.push(json!({
                "id": &*b.id, "scope": b.scope.name(), "subject": &*b.subject,
                "windows": windows,
                "reserved": fmt(used.reserved_spend),
                "reserved_tokens": used.reserved_tokens,
            }));
        }
        json!({"currency": &*rt.currency, "now_unix": now,
               "note": "spend is estimated from the configured price tables, not invoiced",
               "budgets": rows})
    }
}

/// A model at run time.
#[derive(Debug)]
struct ModelRt {
    name: Arc<str>,
    tenant: Option<Arc<str>>,
    capabilities: Vec<Capability>,
    /// (provider, upstream model, weight).
    targets: Vec<(Arc<Provider>, Arc<str>, u32)>,
    fallbacks: Vec<Arc<str>>,
    max_output: u32,
    turn: AtomicU64,
}

impl ModelRt {
    fn can(&self, c: Capability) -> bool {
        self.capabilities.contains(&c)
    }

    /// Targets in this call's order: the weighted round robin's pick
    /// first, then the others in document order; healthy ones before
    /// unhealthy ones.
    fn ordered(&self) -> Vec<(Arc<Provider>, Arc<str>)> {
        let total: u64 = self.targets.iter().map(|t| u64::from(t.2)).sum();
        let mut first = 0;
        if total > 0 {
            let mut at = self.turn.fetch_add(1, Ordering::Relaxed) % total;
            for (i, t) in self.targets.iter().enumerate() {
                if at < u64::from(t.2) {
                    first = i;
                    break;
                }
                at -= u64::from(t.2);
            }
        }
        let mut list: Vec<(Arc<Provider>, Arc<str>)> = std::iter::once(first)
            .chain((0..self.targets.len()).filter(|i| *i != first))
            .filter_map(|i| self.targets.get(i))
            .map(|(p, m, _)| (p.clone(), m.clone()))
            .collect();
        list.sort_by_key(|(p, _)| !p.healthy());
        list
    }
}

/// Everything AI routes of one document use.
#[derive(Debug)]
pub struct AiRuntime {
    spec: AiGatewaySettings,
    providers: HashMap<Arc<str>, Arc<Provider>>,
    models: HashMap<Arc<str>, Arc<ModelRt>>,
    pricing: Pricing,
    budgets: Budgets,
    store: Arc<BudgetStore>,
    usage: Arc<usage::Usage>,
    currency: Arc<str>,
    limits: AiLimits,
    pub persist: bool,
    pub flush_seconds: u32,
    /// Request bodies built for candidates (each one a copy of the
    /// request): a measure of the memory a call takes.
    prepared: AtomicU64,
}

impl AiRuntime {
    /// The runtime for `cfg` (the control path): `None` without an
    /// `ai_gateway` section. Providers whose settings did not change are
    /// the running ones.
    pub fn prepare(
        cfg: &GatewayConfig,
        shared: &AiShared,
    ) -> Result<Option<Arc<Self>>, ConfigError> {
        let Some(a) = &cfg.ai_gateway else {
            return Ok(None);
        };
        let err = |path: String, message: String| ConfigError { path, message };
        let mut providers = HashMap::new();
        {
            let live = shared.providers.lock().unwrap_or_else(|e| e.into_inner());
            for (i, p) in a.providers.iter().enumerate() {
                let at = format!("ai_gateway.providers[{i}]");
                let rt = match live.get(p.id.as_str()) {
                    Some(running) if running.spec == *p => running.clone(),
                    _ => Arc::new(Provider::new(p, &at).map_err(|e| err(at.clone(), e))?),
                };
                providers.insert(Arc::from(p.id.as_str()), rt);
            }
        }
        let mut models = HashMap::new();
        for (i, m) in a.models.iter().enumerate() {
            let mut targets = Vec::new();
            for (j, t) in m.targets.iter().enumerate() {
                let p = providers.get(t.provider.as_str()).ok_or_else(|| {
                    err(
                        format!("ai_gateway.models[{i}].targets[{j}].provider"),
                        format!("no provider '{}'", t.provider),
                    )
                })?;
                if p.dialect() == Dialect::Gemini && gemini_model(&t.model).is_none() {
                    return Err(err(
                        format!("ai_gateway.models[{i}].targets[{j}].model"),
                        "a Gemini model name is one path segment (models/ may be left out)".into(),
                    ));
                }
                targets.push((p.clone(), Arc::from(t.model.as_str()), t.weight));
            }
            models.insert(
                Arc::from(m.name.as_str()),
                Arc::new(ModelRt {
                    name: m.name.as_str().into(),
                    tenant: m.tenant.as_deref().map(Arc::from),
                    capabilities: m.capabilities.clone(),
                    targets,
                    fallbacks: m.fallbacks.iter().map(|f| Arc::from(f.as_str())).collect(),
                    max_output: m.max_output_tokens,
                    turn: AtomicU64::new(0),
                }),
            );
        }
        shared.usage.configure(a.limits.max_series);
        Ok(Some(Arc::new(Self {
            spec: a.clone(),
            providers,
            models,
            pricing: Pricing::new(&a.pricing),
            budgets: Budgets::new(&a.budgets),
            store: shared.budgets.clone(),
            usage: shared.usage.clone(),
            currency: a.currency.as_str().into(),
            limits: a.limits,
            persist: a.persist,
            flush_seconds: a.flush_seconds,
            prepared: AtomicU64::new(0),
        })))
    }

    pub fn provider_count(&self) -> usize {
        self.providers.len()
    }

    /// A provider of the live document (connection tests).
    pub fn provider(&self, id: &str) -> Option<Arc<Provider>> {
        self.providers.get(id).cloned()
    }

    pub fn usage_report(&self, q: &usage::Query) -> Value {
        self.usage
            .query(q, &self.currency, crate::api_gateway::now_unix())
    }

    pub fn max_response_bytes(&self) -> usize {
        self.limits.max_response_bytes as usize
    }

    /// Request bodies built for candidates since the runtime started.
    pub fn prepared_requests(&self) -> u64 {
        self.prepared.load(Ordering::Relaxed)
    }
}

/// A Gemini model as a path segment: `models/` removed, nothing that
/// would leave the segment.
fn gemini_model(m: &str) -> Option<&str> {
    let m = m.strip_prefix("models/").unwrap_or(m);
    (!m.is_empty() && !m.contains(['/', '?', '#', '%'])).then_some(m)
}

/// An AI route, compiled.
#[derive(Debug)]
pub struct RouteAi {
    rt: Arc<AiRuntime>,
    tenant: Arc<str>,
    /// The route's path prefix without its last `/`.
    prefix: Box<str>,
    /// Models this route serves, by name.
    models: Vec<Arc<ModelRt>>,
}

impl RouteAi {
    pub fn compile(
        a: &AiRoute,
        rt: Option<&Arc<AiRuntime>>,
        tenant: &str,
        path_prefix: &str,
    ) -> Result<Self, String> {
        let rt = rt.ok_or("the ai action needs the ai_gateway section")?;
        let mut models: Vec<Arc<ModelRt>> = if a.models.is_empty() {
            rt.models.values().cloned().collect()
        } else {
            a.models
                .iter()
                .map(|n| {
                    rt.models
                        .get(n.as_str())
                        .cloned()
                        .ok_or_else(|| format!("no model '{n}'"))
                })
                .collect::<Result<_, _>>()?
        };
        models.retain(|m| m.tenant.as_deref().is_none_or(|t| t == tenant));
        models.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Self {
            rt: rt.clone(),
            tenant: tenant.into(),
            prefix: path_prefix.trim_end_matches('/').into(),
            models,
        })
    }

    fn model(&self, name: &str) -> Option<&Arc<ModelRt>> {
        self.models
            .binary_search_by(|m| (*m.name).cmp(name))
            .ok()
            .map(|i| &self.models[i])
    }

    /// Answers a request of the route. (A boxed `Send` future: proving
    /// `Send` here, with concrete lifetimes, keeps the proxy's future
    /// provably `Send`.)
    pub fn serve(
        &self,
        req: Request<InBody>,
    ) -> Pin<Box<dyn std::future::Future<Output = Response<Body>> + Send + '_>> {
        Box::pin(self.serve_inner(req))
    }

    async fn serve_inner(&self, req: Request<InBody>) -> Response<Body> {
        let caller = req
            .extensions()
            .get::<crate::api_gateway::ApiCall>()
            .map(crate::api_gateway::ApiCall::caller)
            .unwrap_or_default();
        let path = req.uri().path();
        let rest = path.strip_prefix(&*self.prefix).unwrap_or(path);
        let rest = match rest.strip_prefix("/v1") {
            Some(r) if r.is_empty() || r.starts_with('/') => r,
            _ => rest,
        };
        let rest = rest.to_owned();
        match (req.method().clone(), rest.as_str()) {
            (Method::GET, "/models") => {
                let data: Vec<Value> = self.models.iter().map(|m| model_entry(&m.name)).collect();
                json_response(StatusCode::OK, &json!({"object": "list", "data": data}))
            }
            (Method::GET, p) if p.starts_with("/models/") => {
                match self.model(&p["/models/".len()..]) {
                    Some(m) => json_response(StatusCode::OK, &model_entry(&m.name)),
                    None => model_not_found(&p["/models/".len()..]),
                }
            }
            (Method::POST, "/chat/completions") => self.call(req, Kind::Chat, caller).await,
            (Method::POST, "/embeddings") => self.call(req, Kind::Embeddings, caller).await,
            (_, "/models" | "/chat/completions" | "/embeddings") => {
                let mut r = error(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "invalid_request_error",
                    "method_not_allowed",
                    "this endpoint does not take this method",
                );
                let allow = if rest == "/models" { "GET" } else { "POST" };
                r.headers_mut()
                    .insert(header::ALLOW, HeaderValue::from_static(allow));
                r
            }
            _ => error(
                StatusCode::NOT_FOUND,
                "invalid_request_error",
                "unknown_endpoint",
                "this AI endpoint serves /v1/chat/completions, /v1/embeddings and /v1/models",
            ),
        }
    }

    async fn call(
        &self,
        req: Request<InBody>,
        kind: Kind,
        (consumer, key): (Option<Arc<str>>, Option<Arc<str>>),
    ) -> Response<Body> {
        let rt = &self.rt;
        let limit = rt.limits.max_request_bytes as usize;
        let bytes = match read_limited(req.into_body(), limit, REQUEST_IDLE).await {
            Ok(b) => b,
            Err(ReadError::TooLarge) => {
                return error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "invalid_request_error",
                    "request_too_large",
                    &format!("the request body is larger than {limit} bytes"),
                );
            }
            Err(_) => {
                return error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request_error",
                    "body_unreadable",
                    "the request body could not be read",
                );
            }
        };
        let body: Map<String, Value> = match serde_json::from_slice(&bytes) {
            Ok(Value::Object(o)) => o,
            _ => {
                return error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request_error",
                    "invalid_json",
                    "the request body must be a JSON object",
                );
            }
        };
        let Some(name) = body.get("model").and_then(Value::as_str) else {
            return bad_param("model", "model is required");
        };
        let Some(model) = self.model(name).cloned() else {
            return model_not_found(name);
        };
        let mut plan = match self.plan(&body, &model, kind) {
            Ok(p) => p,
            Err(resp) => return resp,
        };

        // Budgets: reserve the most the call can cost on any candidate,
        // each with its own output limit and price. A candidate without a
        // price is not tried while a spend budget applies.
        let now = crate::api_gateway::now_unix();
        let applicable = rt
            .budgets
            .applicable(consumer.as_deref(), key.as_deref(), &self.tenant);
        let has_spend = applicable.iter().any(|b| b.has_spend());
        let reserve_in = bytes.len() as u64;
        let mut unpriced: Option<(Arc<str>, Arc<str>)> = None;
        let mut candidates = Vec::with_capacity(plan.candidates.len());
        for c in std::mem::take(&mut plan.candidates) {
            let price = rt.pricing.at(&c.provider.id, &c.upstream, now);
            if price.is_none() && has_spend {
                unpriced.get_or_insert((c.upstream.clone(), c.provider.id.clone()));
                continue;
            }
            candidates.push((c, price));
        }
        if candidates.is_empty()
            && let Some((upstream, provider)) = unpriced
        {
            return error(
                StatusCode::FORBIDDEN,
                "permission_error",
                "unpriced_model",
                &format!(
                    "a spend budget applies but '{upstream}' of provider '{provider}' has no price; add it to ai_gateway.pricing"
                ),
            );
        }
        let reservation = if applicable.is_empty() {
            None
        } else {
            let (mut spend, mut out) = (0u64, 0u64);
            for (c, price) in &candidates {
                let max_out = plan.max_out(c);
                out = out.max(max_out);
                if let Some(p) = price {
                    spend = spend.max(p.cost(reserve_in, 0, max_out));
                }
            }
            match rt
                .store
                .reserve(&applicable, spend, reserve_in.saturating_add(out), now)
            {
                Ok(r) => Some(r),
                Err(e) => return budget_exhausted(&e, &rt.currency),
            }
        };

        let mut acct = Accounting {
            rt: rt.clone(),
            series: usage::SeriesKey {
                tenant: self.tenant.clone(),
                consumer: consumer.unwrap_or_else(|| "-".into()),
                key: key.unwrap_or_else(|| "-".into()),
                model: model.name.clone(),
                provider: Arc::from("-"),
                upstream: Arc::from("-"),
            },
            price: None,
            reservation,
            started: Instant::now(),
            prompt_estimate: translate::estimate_tokens(translate::prompt_text_bytes(&body)),
            reserve_in,
            max_out: 0,
            in_flight: false,
            done: false,
        };

        // Each candidate's request is built just before it is tried (one
        // copy of the request at a time), after its provider had a slot;
        // one that cannot take the request as it is is skipped, never
        // given less.
        let mut last: Option<Response<Body>> = None;
        let mut refused: Option<(Arc<str>, Unsupported)> = None;
        let mut sent = 0;
        for (c, price) in candidates {
            if sent >= MAX_ATTEMPTS {
                break;
            }
            let Some(permit) = c.provider.try_slot() else {
                last = Some(error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "server_error",
                    "provider_busy",
                    &format!(
                        "provider '{}' has max_concurrency calls in flight",
                        c.provider.id
                    ),
                ));
                continue;
            };
            let p = match prepare(&body, &c, &plan, kind, price) {
                Ok(p) => p,
                Err(u) => {
                    refused.get_or_insert((c.provider.id.clone(), u));
                    continue;
                }
            };
            rt.prepared.fetch_add(1, Ordering::Relaxed);
            sent += 1;
            acct.series.provider = p.provider.id.clone();
            acct.series.upstream = p.upstream.clone();
            acct.price = p.price;
            acct.max_out = p.max_tokens;
            acct.in_flight = true;
            let opened = p
                .provider
                .call(Method::POST, &p.path, p.body.clone(), true)
                .await;
            let opened = match opened {
                Ok(o) => o,
                Err(OpenError::NotSent(e)) => {
                    acct.in_flight = false;
                    tracing::warn!(provider = %p.provider.id, error = %e, "AI provider not reached; trying the next candidate");
                    p.provider.failed(&e);
                    last = Some(error(
                        StatusCode::BAD_GATEWAY,
                        "server_error",
                        "provider_unreachable",
                        &format!("provider '{}' could not be reached", p.provider.id),
                    ));
                    continue;
                }
                Err(OpenError::Sent(e)) => {
                    // The provider may be working on it (and billing it):
                    // never sent again, and charged at its most.
                    tracing::warn!(provider = %p.provider.id, error = %e, "AI call failed after it was sent; not retried");
                    p.provider.failed(&e);
                    acct.unknown(Usage::default(), 0, None);
                    return error(
                        StatusCode::GATEWAY_TIMEOUT,
                        "server_error",
                        "provider_failed",
                        &format!(
                            "provider '{}' did not answer after the request was sent; it is not retried elsewhere because it may have been processed",
                            p.provider.id
                        ),
                    );
                }
            };
            let status = opened.status;
            let retry_after = opened.headers.get(header::RETRY_AFTER).cloned();
            if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
                // An error answer is not billed.
                acct.in_flight = false;
                p.provider.failed(&format!("answered {status}"));
                tracing::warn!(provider = %p.provider.id, status = status.as_u16(), "AI provider answered with an error; trying the next candidate");
                let body = read_limited(opened.body, MAX_ERROR_BODY, p.provider.idle_timeout())
                    .await
                    .unwrap_or_default();
                last = Some(provider_error(
                    status,
                    retry_after.as_ref(),
                    &body,
                    &p.provider.id,
                ));
                continue;
            }
            if !status.is_success() {
                // The provider refused the request itself (4xx): another
                // provider would most likely refuse it too.
                if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
                    p.provider.failed(&format!(
                        "the provider refused the gateway's credentials ({status})"
                    ));
                } else {
                    p.provider.succeeded();
                }
                let body = read_limited(opened.body, MAX_ERROR_BODY, p.provider.idle_timeout())
                    .await
                    .unwrap_or_default();
                acct.refused();
                return provider_error(status, retry_after.as_ref(), &body, &p.provider.id);
            }
            p.provider.succeeded();
            let mut headers = vec![
                (PROVIDER_HEADER, header_value(&p.provider.id)),
                (MODEL_HEADER, header_value(&p.upstream)),
            ];
            if p.fallback {
                headers.push((FALLBACK_HEADER, header_value(&p.model)));
            }
            if plan.added_max_tokens && kind == Kind::Chat {
                headers.push((MAX_TOKENS_HEADER, HeaderValue::from(p.max_tokens)));
            }
            let resp = if plan.stream {
                stream_response(
                    opened,
                    permit,
                    acct,
                    &p,
                    &plan,
                    rt.limits.max_event_bytes as usize,
                )
            } else {
                complete_response(opened, permit, acct, &p, kind, rt).await
            };
            return with_headers(resp, headers);
        }
        acct.refused();
        if last.is_none()
            && let Some((provider, u)) = refused
        {
            return json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": {
                    "message": format!(
                        "provider '{provider}' cannot take these parameters as given (they are refused, not dropped): {}",
                        u.0.join(", ")
                    ),
                    "type": "invalid_request_error", "param": Value::Null,
                    "code": "unsupported_parameter", "unsupported": u.0,
                }}),
            );
        }
        last.unwrap_or_else(|| {
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "server_error",
                "no_provider",
                "no provider is available for this model",
            )
        })
    }

    /// What a call needs and which candidates may serve it.
    fn plan(
        &self,
        body: &Map<String, Value>,
        model: &Arc<ModelRt>,
        kind: Kind,
    ) -> Result<Plan, Response<Body>> {
        let mut needed = vec![match kind {
            Kind::Chat => Capability::Chat,
            Kind::Embeddings => Capability::Embeddings,
        }];
        let mut stream = false;
        let mut max_tokens = None;
        let mut added_max_tokens = false;
        let mut include_usage = false;
        if kind == Kind::Chat {
            if !body.get("messages").is_some_and(Value::is_array) {
                return Err(bad_param("messages", "messages must be a list"));
            }
            let n = translate::chat_needs(body);
            for (on, c) in [
                (n.tools, Capability::Tools),
                (n.vision, Capability::Vision),
                (n.streaming, Capability::Streaming),
                (n.json, Capability::Json),
            ] {
                if on {
                    needed.push(c);
                }
            }
            stream = n.streaming;
            include_usage = translate::wants_stream_usage(body);
            match translate::requested_max_tokens(body) {
                Err(e) => return Err(bad_param("max_tokens", &e)),
                Ok(Some(n)) if n > u64::from(model.max_output) => {
                    return Err(bad_param(
                        "max_tokens",
                        &format!(
                            "{n} is over the limit of model '{}' ({})",
                            model.name, model.max_output
                        ),
                    ));
                }
                Ok(Some(n)) => max_tokens = Some(n),
                Ok(None) => {
                    max_tokens = Some(u64::from(model.max_output));
                    added_max_tokens = true;
                }
            }
        }
        let missing: Vec<&str> = needed
            .iter()
            .filter(|c| !model.can(**c))
            .map(|c| c.name())
            .collect();
        if !missing.is_empty() {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "invalid_request_error",
                "model_capability",
                &format!(
                    "model '{}' does not support what this request uses: {}",
                    model.name,
                    missing.join(", ")
                ),
            ));
        }
        let mut candidates: Vec<Candidate> = model
            .ordered()
            .into_iter()
            .map(|(provider, upstream)| Candidate {
                provider,
                upstream,
                model: model.name.clone(),
                fallback: false,
                max_output: model.max_output,
            })
            .collect();
        for f in &model.fallbacks {
            let Some(fm) = self.rt.models.get(f) else {
                continue;
            };
            // Never a fallback that cannot do what was asked.
            if needed.iter().any(|c| !fm.can(*c))
                || (!added_max_tokens && max_tokens.is_some_and(|n| n > u64::from(fm.max_output)))
            {
                continue;
            }
            candidates.extend(
                fm.ordered()
                    .into_iter()
                    .map(|(provider, upstream)| Candidate {
                        provider,
                        upstream,
                        model: fm.name.clone(),
                        fallback: true,
                        max_output: fm.max_output,
                    }),
            );
        }
        candidates.truncate(MAX_CANDIDATES);
        Ok(Plan {
            candidates,
            stream,
            include_usage,
            max_tokens,
            added_max_tokens,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Chat,
    Embeddings,
}

#[derive(Debug)]
struct Candidate {
    provider: Arc<Provider>,
    upstream: Arc<str>,
    model: Arc<str>,
    fallback: bool,
    max_output: u32,
}

#[derive(Debug)]
struct Plan {
    candidates: Vec<Candidate>,
    stream: bool,
    /// The client asked for the usage chunk.
    include_usage: bool,
    /// The output limit sent upstream (chat).
    max_tokens: Option<u64>,
    /// `max_tokens` is the model's, added because the client set none.
    added_max_tokens: bool,
}

impl Plan {
    /// The output limit sent to `c` (chat; 0 for embeddings): the
    /// client's, or the candidate's own model's when the client set none.
    fn max_out(&self, c: &Candidate) -> u64 {
        if self.added_max_tokens {
            u64::from(c.max_output)
        } else {
            self.max_tokens.unwrap_or(0)
        }
    }
}

/// A candidate with its request ready.
#[derive(Debug)]
struct Prepared {
    provider: Arc<Provider>,
    upstream: Arc<str>,
    model: Arc<str>,
    fallback: bool,
    /// The output limit sent (chat; 0 for embeddings).
    max_tokens: u64,
    path: String,
    body: Bytes,
    price: Option<Price>,
}

fn prepare(
    body: &Map<String, Value>,
    c: &Candidate,
    plan: &Plan,
    kind: Kind,
    price: Option<Price>,
) -> Result<Prepared, Unsupported> {
    // A fallback model's own limit applies when the client set none.
    let max_out = plan.max_out(c);
    let max_tokens = (kind == Kind::Chat).then_some(max_out);
    let (path, value) = match (c.provider.dialect(), kind) {
        (Dialect::OpenAi, _) => {
            if kind == Kind::Chat {
                let mut out = Unsupported::default();
                translate::openai_price_fields(body, price.is_some(), &mut out);
                if !out.0.is_empty() {
                    return Err(out);
                }
            }
            let mut b = body.clone();
            b.insert("model".into(), json!(&*c.upstream));
            if kind == Kind::Chat {
                // Exactly one output limit, in the name the server reads:
                // OpenAI's own API max_completion_tokens; compatible
                // servers (Ollama, vLLM, ...) max_tokens.
                b.remove("max_tokens");
                b.remove("max_completion_tokens");
                let field = if c.provider.kind()
                    == ployrix_gateway_config::ai_gateway::AiProviderKind::Openai
                {
                    "max_completion_tokens"
                } else {
                    "max_tokens"
                };
                b.insert(field.into(), json!(max_out));
                if plan.stream {
                    let opts = b.entry("stream_options").or_insert_with(|| json!({}));
                    if !opts.is_object() {
                        *opts = json!({});
                    }
                    opts["include_usage"] = json!(true);
                }
            }
            let path = match kind {
                Kind::Chat => "/chat/completions",
                Kind::Embeddings => "/embeddings",
            };
            (path.to_owned(), Value::Object(b))
        }
        (Dialect::Anthropic, Kind::Chat) => (
            "/messages".to_owned(),
            translate::anthropic_chat(body, &c.upstream, max_tokens.unwrap_or(4_096))?,
        ),
        (Dialect::Anthropic, Kind::Embeddings) => {
            return Err(Unsupported(vec![
                "embeddings (Anthropic has no embeddings API)".into(),
            ]));
        }
        (Dialect::Gemini, Kind::Chat) => {
            let m = gemini_model(&c.upstream).unwrap_or(&c.upstream);
            let path = if plan.stream {
                format!("/models/{m}:streamGenerateContent?alt=sse")
            } else {
                format!("/models/{m}:generateContent")
            };
            (
                path,
                translate::gemini_chat(body, max_tokens.unwrap_or(4_096))?,
            )
        }
        (Dialect::Gemini, Kind::Embeddings) => {
            let m = gemini_model(&c.upstream).unwrap_or(&c.upstream);
            (
                format!("/models/{m}:batchEmbedContents"),
                translate::gemini_embeddings(body, m)?,
            )
        }
    };
    let bytes = serde_json::to_vec(&value).map_err(|e| Unsupported(vec![e.to_string()]))?;
    Ok(Prepared {
        price,
        provider: c.provider.clone(),
        upstream: c.upstream.clone(),
        model: c.model.clone(),
        fallback: c.fallback,
        max_tokens: max_tokens.unwrap_or(0),
        path,
        body: Bytes::from(bytes),
    })
}

/// Keeps a call's accounting until it is finished (or dropped): the
/// reservation is replaced by the real cost and the usage is counted,
/// however the call ends.
#[derive(Debug)]
struct Accounting {
    rt: Arc<AiRuntime>,
    series: usage::SeriesKey,
    price: Option<Price>,
    reservation: Option<Reservation>,
    started: Instant,
    prompt_estimate: u64,
    /// Prompt tokens reserved (each request byte counted as a token).
    reserve_in: u64,
    /// The output limit sent to the provider now trying the call.
    max_out: u64,
    /// A request is with the provider (billable whatever happens next).
    in_flight: bool,
    done: bool,
}

impl Accounting {
    /// Settles a call that completed with `u`; when the provider reported
    /// nothing the tokens are estimated and counted as estimated.
    fn finish(&mut self, mut u: Usage, generated_bytes: usize, ttft: Option<Duration>) {
        let estimated = !u.reported;
        if estimated {
            u.prompt = self.prompt_estimate;
            u.completion = translate::estimate_tokens(generated_bytes);
        }
        self.record(u, estimated, false, ttft);
    }

    /// The provider may have done (and billed) the whole call but what it
    /// did is unknown: sent and not answered, the client gone, the answer
    /// unreadable, a stream cut short. Charged at the most the call could
    /// cost on this provider (its full reservation: every request byte as
    /// a prompt token, the full output limit), or at what it reported or
    /// streamed when that is more; counted as estimated.
    fn unknown(&mut self, seen: Usage, generated_bytes: usize, ttft: Option<Duration>) {
        let prompt = if seen.reported { seen.prompt } else { 0 };
        let u = Usage {
            prompt: self.reserve_in.max(prompt),
            completion: self
                .max_out
                .max(seen.completion)
                .max(translate::estimate_tokens(generated_bytes)),
            cached: 0,
            reasoning: seen.reasoning,
            reported: false,
        };
        self.record(u, true, true, ttft);
    }

    /// Nothing billable happened (not sent, refused, an error answer).
    fn refused(&mut self) {
        self.record(Usage::default(), false, true, None);
    }

    fn record(&mut self, u: Usage, estimated: bool, error: bool, ttft: Option<Duration>) {
        if self.done {
            return;
        }
        self.done = true;
        self.in_flight = false;
        let cost = self
            .price
            .map_or(0, |p| p.cost(u.prompt, u.cached, u.completion));
        let now = crate::api_gateway::now_unix();
        if let Some(r) = self.reservation.take() {
            r.settle(cost, u.total(), now);
        }
        if self.series.provider.as_ref() == "-" {
            return;
        }
        self.rt.usage.record(
            &self.series,
            &usage::Call {
                error,
                prompt: u.prompt,
                completion: u.completion,
                cached: u.cached,
                reasoning: u.reasoning,
                estimated,
                cost_nanos: cost,
                unpriced: self.price.is_none(),
                latency_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
                ttft_ms: ttft.map(|t| u64::try_from(t.as_millis()).unwrap_or(u64::MAX)),
            },
            now,
        );
        tracing::info!(
            target: "ai",
            tenant = %self.series.tenant,
            consumer = %self.series.consumer,
            model = %self.series.model,
            provider = %self.series.provider,
            upstream_model = %self.series.upstream,
            prompt_tokens = u.prompt,
            completion_tokens = u.completion,
            estimated,
            error,
            "AI call"
        );
    }
}

impl Drop for Accounting {
    fn drop(&mut self) {
        // A call dropped while the provider had it (the client went away
        // during a non-streamed call) may have been billed in full.
        if self.in_flight {
            self.unknown(Usage::default(), 0, None);
        } else {
            self.refused();
        }
    }
}

/// Reads a body to its end: at most `max` bytes, at most `idle` between
/// two chunks.
pub(crate) async fn read_limited<B>(
    mut body: B,
    max: usize,
    idle: Duration,
) -> Result<Bytes, ReadError>
where
    B: http_body::Body<Data = Bytes> + Unpin,
    B::Error: std::fmt::Display,
{
    let mut buf = bytes::BytesMut::new();
    loop {
        let frame = tokio::time::timeout(idle, body.frame())
            .await
            .map_err(|_| ReadError::Idle)?;
        match frame {
            None => return Ok(buf.freeze()),
            Some(Err(e)) => return Err(ReadError::Broken(e.to_string())),
            Some(Ok(f)) => {
                if let Ok(d) = f.into_data() {
                    if buf.len() + d.len() > max {
                        return Err(ReadError::TooLarge);
                    }
                    buf.extend_from_slice(&d);
                }
            }
        }
    }
}

/// Longest pause while a client sends its request body.
const REQUEST_IDLE: Duration = Duration::from_secs(60);

/// Why a body could not be read.
#[derive(Debug)]
pub(crate) enum ReadError {
    TooLarge,
    Idle,
    Broken(String),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge => f.write_str("the body is over the size limit"),
            Self::Idle => f.write_str("the other side stopped sending"),
            Self::Broken(e) => write!(f, "reading the body failed: {e}"),
        }
    }
}

async fn complete_response(
    opened: crate::api_gateway::outbound::Opened,
    permit: tokio::sync::OwnedSemaphorePermit,
    mut acct: Accounting,
    p: &Prepared,
    kind: Kind,
    rt: &AiRuntime,
) -> Response<Body> {
    let body = read_limited(
        opened.body,
        rt.max_response_bytes(),
        p.provider.idle_timeout(),
    )
    .await;
    drop(opened.conn);
    drop(permit);
    let body = match body {
        Ok(b) => b,
        Err(e) => {
            // Over the size limit or stalled: the provider has done (and
            // billed) the call, or still is.
            let e = format!("the provider's answer: {e}");
            p.provider.failed(&e);
            acct.unknown(Usage::default(), 0, None);
            return error(
                StatusCode::BAD_GATEWAY,
                "server_error",
                "provider_failed",
                &e,
            );
        }
    };
    let Ok(v) = serde_json::from_slice::<Value>(&body) else {
        acct.unknown(Usage::default(), body.len(), None);
        return error(
            StatusCode::BAD_GATEWAY,
            "server_error",
            "provider_failed",
            "the provider's answer is not JSON",
        );
    };
    let created = crate::api_gateway::now_unix();
    let translated: Result<(Option<Value>, Usage), String> = match (p.provider.dialect(), kind) {
        (Dialect::OpenAi, _) => Ok((
            None,
            v.get("usage")
                .and_then(translate::openai_usage)
                .unwrap_or_default(),
        )),
        (Dialect::Anthropic, _) => {
            translate::anthropic_response(&v, created).map(|(v, u)| (Some(v), u))
        }
        (Dialect::Gemini, Kind::Chat) => {
            translate::gemini_response(&v, &p.upstream, created).map(|(v, u)| (Some(v), u))
        }
        (Dialect::Gemini, Kind::Embeddings) => translate::gemini_embeddings_response(
            &v,
            &p.upstream,
            acct.prompt_estimate.saturating_mul(4) as usize,
        )
        .map(|(v, u)| (Some(v), u)),
    };
    match translated {
        Ok((out, usage)) => {
            let generated = generated_text_bytes(out.as_ref().unwrap_or(&v));
            acct.finish(usage, generated, None);
            let mut r = match out {
                // The provider's own bytes when it speaks the format.
                None => Response::new(full(body)),
                Some(v) => Response::new(full(serde_json::to_vec(&v).unwrap_or_default())),
            };
            let h = r.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            r
        }
        Err(e) => {
            acct.unknown(Usage::default(), body.len(), None);
            error(
                StatusCode::BAD_GATEWAY,
                "server_error",
                "untranslatable_answer",
                &e,
            )
        }
    }
}

/// Bytes of generated text in a chat completion (for estimates).
fn generated_text_bytes(v: &Value) -> usize {
    v.get("choices")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|c| {
            c.pointer("/message/content")
                .and_then(Value::as_str)
                .map_or(0, str::len)
                + c.pointer("/message/tool_calls")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|t| t.pointer("/function/arguments").and_then(Value::as_str))
                    .map(str::len)
                    .sum::<usize>()
        })
        .sum()
}

/// OpenAI-format chunks passed through: the usage chunk is read, and
/// removed again when the client did not ask for it.
#[derive(Debug)]
struct OpenAiStream {
    client_wants_usage: bool,
    usage: Usage,
    bytes: usize,
}

impl StreamTranslator for OpenAiStream {
    fn feed(&mut self, event: &sse::Event) -> Result<Vec<String>, String> {
        if event.data.trim() == "[DONE]" {
            return Ok(Vec::new());
        }
        let v: Value = serde_json::from_str(&event.data)
            .map_err(|_| "the provider sent an event that is not JSON".to_owned())?;
        if let Some(u) = v.get("usage").and_then(translate::openai_usage) {
            self.usage = u;
        }
        let choices = v.get("choices").and_then(Value::as_array);
        for c in choices.into_iter().flatten() {
            self.bytes = self.bytes.saturating_add(
                c.pointer("/delta/content")
                    .and_then(Value::as_str)
                    .map_or(0, str::len),
            );
            for t in c
                .pointer("/delta/tool_calls")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                self.bytes = self.bytes.saturating_add(
                    t.pointer("/function/arguments")
                        .and_then(Value::as_str)
                        .map_or(0, str::len),
                );
            }
        }
        let usage_only =
            choices.is_some_and(Vec::is_empty) && v.get("usage").is_some_and(Value::is_object);
        if usage_only && !self.client_wants_usage {
            return Ok(Vec::new());
        }
        Ok(vec![event.data.clone()])
    }

    fn finish(&mut self) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }

    fn usage(&self) -> Usage {
        self.usage
    }

    fn generated_bytes(&self) -> usize {
        self.bytes
    }
}

fn stream_response(
    opened: crate::api_gateway::outbound::Opened,
    permit: tokio::sync::OwnedSemaphorePermit,
    acct: Accounting,
    p: &Prepared,
    plan: &Plan,
    max_event: usize,
) -> Response<Body> {
    let created = crate::api_gateway::now_unix();
    let translator: Box<dyn StreamTranslator> = match p.provider.dialect() {
        Dialect::OpenAi => Box::new(OpenAiStream {
            client_wants_usage: plan.include_usage,
            usage: Usage::default(),
            bytes: 0,
        }),
        Dialect::Anthropic => {
            Box::new(translate::AnthropicStream::new(created, plan.include_usage))
        }
        Dialect::Gemini => Box::new(translate::GeminiStream::new(
            &p.upstream,
            created,
            plan.include_usage,
        )),
    };
    let idle = p.provider.idle_timeout();
    let body = AiStream {
        upstream: opened.body,
        _conn: opened.conn,
        _permit: permit,
        reader: sse::Reader::new(max_event),
        translator,
        idle,
        timer: Box::pin(tokio::time::sleep(idle)),
        acct,
        provider: p.provider.clone(),
        first: None,
        ended: false,
    };
    let mut r = Response::new(Body::wrap(body));
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    h.insert(
        http::HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    r
}

/// A provider's stream, translated as it arrives. Owns the provider's
/// connection: dropped (the client went away), it closes the connection
/// and settles what was used.
struct AiStream {
    upstream: hyper::body::Incoming,
    _conn: ConnGuard,
    _permit: tokio::sync::OwnedSemaphorePermit,
    reader: sse::Reader,
    translator: Box<dyn StreamTranslator>,
    idle: Duration,
    timer: Pin<Box<tokio::time::Sleep>>,
    acct: Accounting,
    provider: Arc<Provider>,
    first: Option<Duration>,
    ended: bool,
}

impl std::fmt::Debug for AiStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AiStream").finish_non_exhaustive()
    }
}

impl AiStream {
    fn frame(text: &mut String, data: &str) {
        text.push_str("data: ");
        text.push_str(data);
        text.push_str("\n\n");
    }

    /// Ends the stream with an error event. A stream that did not end
    /// normally may still be generating (and billed) at the provider:
    /// charged at its full reservation (or what was seen, when more).
    fn fail(&mut self, message: &str) -> Bytes {
        self.ended = true;
        self.provider.failed(message);
        let u = self.translator.usage();
        let bytes = self.translator.generated_bytes();
        self.acct.unknown(u, bytes, self.first);
        let mut text = String::new();
        Self::frame(
            &mut text,
            &json!({"error": {"message": message, "type": "server_error", "code": "provider_stream_failed"}})
                .to_string(),
        );
        Self::frame(&mut text, "[DONE]");
        Bytes::from(text)
    }
}

impl http_body::Body for AiStream {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        loop {
            if this.ended {
                return Poll::Ready(None);
            }
            match Pin::new(&mut this.upstream).poll_frame(cx) {
                Poll::Ready(Some(Ok(f))) => {
                    let Ok(data) = f.into_data() else { continue };
                    let deadline = tokio::time::Instant::now() + this.idle;
                    this.timer.as_mut().reset(deadline);
                    let mut events = Vec::new();
                    if this.reader.feed(&data, &mut events).is_err() {
                        let b = this.fail("the provider sent an event over the size limit");
                        return Poll::Ready(Some(Ok(Frame::data(b))));
                    }
                    let mut text = String::new();
                    for e in &events {
                        match this.translator.feed(e) {
                            Ok(chunks) => {
                                for c in chunks {
                                    Self::frame(&mut text, &c);
                                }
                            }
                            Err(m) => {
                                let tail = this.fail(&m);
                                let mut out = text.into_bytes();
                                out.extend_from_slice(&tail);
                                return Poll::Ready(Some(Ok(Frame::data(Bytes::from(out)))));
                            }
                        }
                    }
                    if !text.is_empty() {
                        if this.first.is_none() {
                            this.first = Some(this.acct.started.elapsed());
                        }
                        return Poll::Ready(Some(Ok(Frame::data(Bytes::from(text)))));
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    let b = this.fail(&format!("the provider's stream broke: {e}"));
                    return Poll::Ready(Some(Ok(Frame::data(b))));
                }
                Poll::Ready(None) => {
                    let mut events = Vec::new();
                    this.reader.finish(&mut events);
                    let mut text = String::new();
                    for e in &events {
                        match this.translator.feed(e) {
                            Ok(chunks) => chunks.iter().for_each(|c| Self::frame(&mut text, c)),
                            Err(m) => {
                                let tail = this.fail(&m);
                                let mut out = text.into_bytes();
                                out.extend_from_slice(&tail);
                                return Poll::Ready(Some(Ok(Frame::data(Bytes::from(out)))));
                            }
                        }
                    }
                    match this.translator.finish() {
                        Ok(chunks) => chunks.iter().for_each(|c| Self::frame(&mut text, c)),
                        Err(m) => {
                            let tail = this.fail(&m);
                            let mut out = text.into_bytes();
                            out.extend_from_slice(&tail);
                            return Poll::Ready(Some(Ok(Frame::data(Bytes::from(out)))));
                        }
                    }
                    Self::frame(&mut text, "[DONE]");
                    this.ended = true;
                    let u = this.translator.usage();
                    let bytes = this.translator.generated_bytes();
                    this.acct.finish(u, bytes, this.first);
                    return Poll::Ready(Some(Ok(Frame::data(Bytes::from(text)))));
                }
                Poll::Pending => {
                    if this.timer.as_mut().poll(cx).is_ready() {
                        let b = this.fail("the provider stopped sending (idle timeout)");
                        return Poll::Ready(Some(Ok(Frame::data(b))));
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

impl Drop for AiStream {
    fn drop(&mut self) {
        if !self.ended {
            // The client went away: the connection closes with `_conn`,
            // but the provider may have generated (and billed) up to the
            // output limit: charged at the full reservation (or what was
            // streamed, when more).
            let u = self.translator.usage();
            let bytes = self.translator.generated_bytes();
            self.acct.unknown(u, bytes, self.first);
        }
    }
}

fn header_value(s: &str) -> HeaderValue {
    HeaderValue::try_from(s).unwrap_or_else(|_| HeaderValue::from_static("-"))
}

fn with_headers(
    mut r: Response<Body>,
    headers: Vec<(&'static str, HeaderValue)>,
) -> Response<Body> {
    for (k, v) in headers {
        r.headers_mut().insert(http::HeaderName::from_static(k), v);
    }
    r
}

fn model_entry(name: &str) -> Value {
    json!({"id": name, "object": "model", "created": 0, "owned_by": "ployrix-gateway"})
}

fn json_response(status: StatusCode, v: &Value) -> Response<Body> {
    let mut r = Response::new(full(serde_json::to_vec(v).unwrap_or_default()));
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// An OpenAI-style error answer.
fn error(status: StatusCode, kind: &str, code: &str, message: &str) -> Response<Body> {
    json_response(
        status,
        &json!({"error": {"message": message, "type": kind, "param": Value::Null, "code": code}}),
    )
}

fn bad_param(param: &str, message: &str) -> Response<Body> {
    json_response(
        StatusCode::BAD_REQUEST,
        &json!({"error": {"message": message, "type": "invalid_request_error", "param": param,
                          "code": "invalid_value"}}),
    )
}

fn model_not_found(name: &str) -> Response<Body> {
    let shown: String = name.chars().take(128).collect();
    error(
        StatusCode::NOT_FOUND,
        "invalid_request_error",
        "model_not_found",
        &format!(
            "the model '{}' does not exist on this route",
            shown.escape_debug()
        ),
    )
}

fn budget_exhausted(e: &budget::Exhausted, currency: &str) -> Response<Body> {
    let mut r = json_response(
        StatusCode::TOO_MANY_REQUESTS,
        &json!({"error": {
            "message": format!(
                "the {} {} budget '{}' has no room for this request (its most possible cost is reserved before the call; a lower max_tokens may fit)",
                e.window, e.kind, e.budget
            ),
            "type": "insufficient_quota", "param": Value::Null, "code": "budget_exceeded",
            "budget": &*e.budget, "window": e.window, "limit": e.kind, "currency": currency,
        }}),
    );
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(e.resets_in.max(1)));
    r
}

/// A provider's error answer, in OpenAI's error format. Credential and
/// rate-limit refusals (whose texts name the gateway's key or account)
/// and server errors get a generic message; another refusal of the
/// request keeps the provider's message, bounded, with anything that
/// looks like a key removed. The provider's body is never logged.
fn provider_error(
    status: StatusCode,
    retry_after: Option<&HeaderValue>,
    body: &[u8],
    provider: &str,
) -> Response<Body> {
    let category = match status.as_u16() {
        401 | 403 => "auth",
        429 => "rate_limit",
        500.. => "server",
        _ => "request",
    };
    tracing::warn!(
        provider,
        status = status.as_u16(),
        category,
        "AI provider refused a call"
    );
    match category {
        "auth" => error(
            StatusCode::BAD_GATEWAY,
            "server_error",
            "provider_auth_failed",
            "the AI provider refused the gateway's credentials",
        ),
        "rate_limit" => {
            let mut r = error(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limit_error",
                "provider_rate_limited",
                &format!("provider '{provider}' is limiting the gateway's calls; try again later"),
            );
            if let Some(v) = retry_after.filter(|v| v.len() <= 64 && v.to_str().is_ok()) {
                r.headers_mut().insert(header::RETRY_AFTER, v.clone());
            }
            r
        }
        "server" => error(
            StatusCode::BAD_GATEWAY,
            "provider_error",
            "provider_error",
            &format!("provider '{provider}' answered {status}"),
        ),
        _ => {
            let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
            let message = v
                .pointer("/error/message")
                .or_else(|| v.get("message"))
                .and_then(Value::as_str)
                .map(|m| without_keys(&m.chars().take(1_000).collect::<String>()))
                .unwrap_or_else(|| format!("provider '{provider}' answered {status}"));
            error(status, "provider_error", "provider_error", &message)
        }
    }
}

/// `text` with every word that looks like a credential (OpenAI and
/// Anthropic `sk-` keys, Google `AIza` keys, bearer tokens) replaced.
fn without_keys(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut bearer = false;
    for (i, word) in text.split(' ').enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let secret = bearer
            || word.contains("AIza")
            || word
                .match_indices("sk-")
                .any(|(i, _)| i == 0 || !word.as_bytes()[i - 1].is_ascii_alphanumeric());
        bearer = word.eq_ignore_ascii_case("bearer");
        out.push_str(if secret { "[redacted]" } else { word });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn text(r: Response<Body>) -> String {
        let b = r.into_body().collect().await.expect("body").to_bytes();
        String::from_utf8_lossy(&b).into_owned()
    }

    #[tokio::test]
    async fn provider_errors_never_carry_keys() {
        let body =
            br#"{"error": {"message": "Invalid key sk-proj-abc123 for model x; key=AIzaSyFAKE"}}"#;
        let t = text(provider_error(StatusCode::BAD_REQUEST, None, body, "p")).await;
        let t2 = text(provider_error(
            StatusCode::BAD_REQUEST,
            None,
            br#"{"message": "token Bearer abc.def rejected"}"#,
            "p",
        ))
        .await;
        assert!(!t2.contains("abc.def"), "{t2}");
        assert!(!t.contains("sk-proj"), "{t}");
        assert!(!t.contains("AIza"), "{t}");
        assert!(t.contains("for model x"), "the rest is kept: {t}");
    }
}
