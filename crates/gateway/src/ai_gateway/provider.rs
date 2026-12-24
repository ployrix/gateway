//! One AI provider at run time: where it is, its key (read from a file,
//! never kept in the document), its connection policy (the API Gateway's
//! outbound client), its concurrency limit and its passive health.

use crate::api_gateway::outbound::{Endpoint, OpenError, Opened, Outbound, SecretFile};
use bytes::Bytes;
use http::Method;
use http::header::{HeaderName, HeaderValue};
use ployrix_gateway_config::ai_gateway::{AiProvider, AiProviderKind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Failures in a row that make a provider unhealthy.
const UNHEALTHY_AFTER: u32 = 3;
/// How long an unhealthy provider is tried only as a last resort.
const COOL_DOWN: Duration = Duration::from_secs(30);
/// Longest error text kept for the admin API.
const MAX_ERROR_LEN: usize = 300;

/// The dialect a provider speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    OpenAi,
    Anthropic,
    Gemini,
}

/// The version header Anthropic requires.
const ANTHROPIC_VERSION: &str = "2023-06-01";

#[derive(Debug)]
pub struct Provider {
    pub spec: AiProvider,
    pub id: Arc<str>,
    pub base: Endpoint,
    outbound: Outbound,
    key: Option<(PathBuf, SecretFile)>,
    limit: Arc<tokio::sync::Semaphore>,
    failures: AtomicU32,
    /// Milliseconds after `epoch` until which the provider is unhealthy.
    unhealthy_until: AtomicU64,
    epoch: Instant,
    last_error: Mutex<Option<(u64, String)>>,
    last_ok: AtomicU64,
}

impl Provider {
    /// Builds the provider (the control path: the CA bundle is read here).
    pub fn new(p: &AiProvider, at: &str) -> Result<Self, String> {
        let url = p
            .base_url()
            .ok_or_else(|| format!("{at}.base_url: needed"))?;
        let base = Endpoint::parse(url).map_err(|e| format!("{at}.base_url: {e}"))?;
        let outbound = Outbound::new(p.ca_bundle.as_deref(), p.allow_private_addresses)
            .map_err(|e| format!("{at}.ca_bundle: {e}"))?;
        Ok(Self {
            spec: p.clone(),
            id: p.id.as_str().into(),
            base,
            outbound,
            key: p
                .api_key_file
                .as_ref()
                .map(|f| (f.clone(), SecretFile::default())),
            limit: Arc::new(tokio::sync::Semaphore::new(p.max_concurrency as usize)),
            failures: AtomicU32::new(0),
            unhealthy_until: AtomicU64::new(0),
            epoch: Instant::now(),
            last_error: Mutex::new(None),
            last_ok: AtomicU64::new(0),
        })
    }

    pub fn kind(&self) -> AiProviderKind {
        self.spec.kind
    }

    pub fn dialect(&self) -> Dialect {
        match self.spec.kind {
            AiProviderKind::Anthropic => Dialect::Anthropic,
            AiProviderKind::Gemini => Dialect::Gemini,
            AiProviderKind::Openai | AiProviderKind::Ollama | AiProviderKind::OpenaiCompatible => {
                Dialect::OpenAi
            }
        }
    }

    pub fn healthy(&self) -> bool {
        self.millis() >= self.unhealthy_until.load(Ordering::Relaxed)
    }

    fn millis(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// A slot for one call, or `None` when `max_concurrency` calls are in
    /// flight.
    pub fn try_slot(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.limit.clone().try_acquire_owned().ok()
    }

    pub fn in_flight(&self) -> usize {
        (self.spec.max_concurrency as usize).saturating_sub(self.limit.available_permits())
    }

    pub fn succeeded(&self) {
        self.failures.store(0, Ordering::Relaxed);
        self.unhealthy_until.store(0, Ordering::Relaxed);
        self.last_ok
            .store(crate::api_gateway::now_unix(), Ordering::Relaxed);
    }

    /// Counts a failure; `error` must not hold anything secret (it is
    /// shown by the admin API).
    pub fn failed(&self, error: &str) {
        let n = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
        if n >= UNHEALTHY_AFTER {
            let until = self
                .millis()
                .saturating_add(u64::try_from(COOL_DOWN.as_millis()).unwrap_or(30_000));
            self.unhealthy_until.store(until, Ordering::Relaxed);
        }
        let text: String = error.chars().take(MAX_ERROR_LEN).collect();
        *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((crate::api_gateway::now_unix(), text));
    }

    /// The headers that authenticate a call (sensitive values).
    async fn auth(&self) -> Result<Vec<(HeaderName, HeaderValue)>, String> {
        let mut h = Vec::new();
        if self.dialect() == Dialect::Anthropic {
            h.push((
                HeaderName::from_static("anthropic-version"),
                HeaderValue::from_static(ANTHROPIC_VERSION),
            ));
        }
        let Some((path, file)) = &self.key else {
            return Ok(h);
        };
        let key = file
            .get(path)
            .await
            .map_err(|e| format!("API key file: {e}"))?;
        let (name, value) = match self.dialect() {
            Dialect::OpenAi => (
                http::header::AUTHORIZATION,
                format!("Bearer {}", key.as_str()),
            ),
            Dialect::Anthropic => (HeaderName::from_static("x-api-key"), key.to_string()),
            Dialect::Gemini => (HeaderName::from_static("x-goog-api-key"), key.to_string()),
        };
        let mut v = HeaderValue::try_from(value)
            .map_err(|_| "API key file: the key is not a valid header value".to_owned())?;
        v.set_sensitive(true);
        h.push((name, v));
        Ok(h)
    }

    /// Sends one call to `path` (below the base URL).
    pub async fn call(
        &self,
        method: Method,
        path: &str,
        body: Bytes,
        json: bool,
    ) -> Result<Opened, OpenError> {
        let mut headers = self.auth().await.map_err(OpenError::NotSent)?;
        if json {
            headers.push((
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ));
        }
        headers.push((
            http::header::ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        ));
        self.outbound
            .open(
                &self.base.join(path),
                method,
                &headers,
                body,
                Duration::from_millis(self.spec.connect_timeout_ms.into()),
                Duration::from_millis(self.spec.first_byte_timeout_ms.into()),
            )
            .await
    }

    pub fn idle_timeout(&self) -> Duration {
        Duration::from_millis(self.spec.idle_timeout_ms.into())
    }

    /// State for `GET /ai-gateway/providers` (no key, no key path).
    pub fn status(&self) -> serde_json::Value {
        let last_error = self
            .last_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let last_ok = self.last_ok.load(Ordering::Relaxed);
        serde_json::json!({
            "id": &*self.id,
            "kind": self.spec.kind.name(),
            "base_url": self.spec.base_url(),
            "has_api_key_file": self.key.is_some(),
            "healthy": self.healthy(),
            "consecutive_failures": self.failures.load(Ordering::Relaxed),
            "in_flight": self.in_flight(),
            "max_concurrency": self.spec.max_concurrency,
            "last_ok_unix": (last_ok > 0).then_some(last_ok),
            "last_error": last_error.map(|(at, e)| serde_json::json!({"at_unix": at, "error": e})),
        })
    }

    /// Lists the provider's models (free for every supported kind; nothing
    /// billable is called).
    pub async fn list_models(&self, max_body: usize) -> Result<Vec<String>, String> {
        let opened = tokio::time::timeout(
            Duration::from_secs(30),
            self.call(Method::GET, "/models", Bytes::new(), false),
        )
        .await
        .map_err(|_| "no answer within 30 s".to_owned())?
        .map_err(|e| e.to_string())?;
        let status = opened.status;
        let body = super::read_limited(opened.body, max_body, self.idle_timeout())
            .await
            .map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!("the provider answered {status}"));
        }
        let v: serde_json::Value =
            serde_json::from_slice(&body).map_err(|_| "the answer is not JSON".to_owned())?;
        // OpenAI, Ollama and Anthropic: `data[].id`; Gemini: `models[].name`.
        let names: Vec<String> = v
            .get("data")
            .and_then(serde_json::Value::as_array)
            .map(|l| l.iter().filter_map(|m| m.get("id")).collect::<Vec<_>>())
            .or_else(|| {
                v.get("models")
                    .and_then(serde_json::Value::as_array)
                    .map(|l| l.iter().filter_map(|m| m.get("name")).collect())
            })
            .unwrap_or_default()
            .into_iter()
            .filter_map(serde_json::Value::as_str)
            .map(|s| {
                s.strip_prefix("models/")
                    .unwrap_or(s)
                    .chars()
                    .take(200)
                    .collect()
            })
            .take(1_000)
            .collect();
        Ok(names)
    }
}
