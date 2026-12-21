//! The AI Gateway module's part of the document: providers (where the
//! models run and how the gateway reaches them), models (the names clients
//! use, with their capabilities, targets and fallbacks), price tables with
//! versions, and budgets attached to API Gateway consumers, keys and
//! tenants. Routes serve it with the `ai` action.
//!
//! No secret is in the document: a provider's API key is read from
//! `api_key_file`. See `docs/adr/G0012-ai-gateway.md`.

use crate::{RouteAction, Validator, is_valid_id};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;

pub const MAX_PROVIDERS: usize = 32;
pub const MAX_MODELS: usize = 256;
pub const MAX_TARGETS: usize = 8;
pub const MAX_FALLBACKS: usize = 4;
pub const MAX_PRICED_MODELS: usize = 512;
pub const MAX_PRICE_VERSIONS: usize = 32;
pub const MAX_BUDGETS: usize = 10_000;
pub const MAX_ROUTE_MODELS: usize = 256;
/// Longest model name (aliases and upstream names).
pub const MAX_MODEL_NAME: usize = 128;
/// Largest amount of money in the document (in whole currency units).
pub const MAX_AMOUNT_UNITS: u64 = 1_000_000_000;
/// Largest token limit of a budget.
pub const MAX_TOKENS_LIMIT: u64 = 1_000_000_000_000_000;
/// Largest `max_output_tokens`.
pub const MAX_OUTPUT_TOKENS: u32 = 10_000_000;

/// Nano-units (10⁻⁹) per whole currency unit.
pub const NANOS: u64 = 1_000_000_000;

/// An amount of money: a decimal string with at most 6 fractional digits
/// (`"12.5"`, `"0.000150"`), kept as micro-units so documents compare and
/// round-trip exactly.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Money(pub u64);

impl Money {
    /// Micro-units (10⁻⁶).
    pub fn micros(self) -> u64 {
        self.0
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        let bad = || format!("'{s}' is not an amount like \"12.50\" (at most 6 decimals)");
        if s.is_empty() || s.len() > 24 {
            return Err(bad());
        }
        let (int, frac) = s.split_once('.').unwrap_or((s, ""));
        if int.is_empty()
            || !int.bytes().all(|b| b.is_ascii_digit())
            || !frac.bytes().all(|b| b.is_ascii_digit())
            || frac.len() > 6
            || (s.contains('.') && frac.is_empty())
        {
            return Err(bad());
        }
        let units: u64 = int.parse().map_err(|_| bad())?;
        if units > MAX_AMOUNT_UNITS {
            return Err(format!("'{s}' is over {MAX_AMOUNT_UNITS}"));
        }
        let mut micros = 0u64;
        for b in frac.bytes().chain(std::iter::repeat(b'0')).take(6) {
            micros = micros * 10 + u64::from(b - b'0');
        }
        Ok(Money(units * 1_000_000 + micros))
    }
}

/// Nano-units as a decimal string (9 fractional digits, trailing zeros
/// trimmed to at least 2): `1500000000` → `"1.50"`.
pub fn format_nanos(n: u64) -> String {
    let mut frac = format!("{:09}", n % NANOS);
    while frac.len() > 2 && frac.ends_with('0') {
        frac.pop();
    }
    format!("{}.{frac}", n / NANOS)
}

impl fmt::Display for Money {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut frac = format!("{:06}", self.0 % 1_000_000);
        while frac.len() > 2 && frac.ends_with('0') {
            frac.pop();
        }
        write!(f, "{}.{frac}", self.0 / 1_000_000)
    }
}

impl fmt::Debug for Money {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Money({self})")
    }
}

impl Serialize for Money {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Money {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Money::parse(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for Money {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Money".into()
    }
    fn json_schema(g: &mut schemars::SchemaGenerator) -> schemars::Schema {
        String::json_schema(g)
    }
}

/// The top-level `ai_gateway` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AiGatewaySettings {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<AiProvider>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<AiModel>,
    /// Prices per (provider, upstream model), with their history.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pricing: Vec<ModelPricing>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub budgets: Vec<AiBudget>,
    /// The currency of every price and budget (ISO 4217 code; amounts are
    /// never converted).
    #[serde(default = "default_currency")]
    pub currency: String,
    #[serde(default, skip_serializing_if = "AiLimits::is_default")]
    pub limits: AiLimits,
    /// Save the day's and month's spend in the state directory
    /// (`--state-dir`), so a restart does not reset budgets.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub persist: bool,
    /// How often changed spend is written (5-3600 seconds).
    #[serde(default = "default_flush", skip_serializing_if = "is_default_flush")]
    pub flush_seconds: u32,
}

fn default_currency() -> String {
    "USD".into()
}
fn yes() -> bool {
    true
}
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_true(b: &bool) -> bool {
    *b
}
fn default_flush() -> u32 {
    30
}
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_default_flush(v: &u32) -> bool {
    *v == default_flush()
}

/// `ai_gateway.limits`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AiLimits {
    /// Largest request body (1 KiB - 32 MiB).
    #[serde(default = "default_request_bytes")]
    pub max_request_bytes: u32,
    /// Largest non-streamed answer read from a provider (1 KiB - 64 MiB).
    #[serde(default = "default_response_bytes")]
    pub max_response_bytes: u32,
    /// Largest server-sent event read from a provider (1 KiB - 8 MiB).
    #[serde(default = "default_event_bytes")]
    pub max_event_bytes: u32,
    /// Analytics series kept (tenant × consumer × key × model × provider);
    /// further ones are counted as `_other` (10-20000).
    #[serde(default = "default_series")]
    pub max_series: u32,
}

fn default_request_bytes() -> u32 {
    4 * 1024 * 1024
}
fn default_response_bytes() -> u32 {
    16 * 1024 * 1024
}
fn default_event_bytes() -> u32 {
    1024 * 1024
}
fn default_series() -> u32 {
    1_000
}

impl Default for AiLimits {
    fn default() -> Self {
        Self {
            max_request_bytes: default_request_bytes(),
            max_response_bytes: default_response_bytes(),
            max_event_bytes: default_event_bytes(),
            max_series: default_series(),
        }
    }
}

impl AiLimits {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// What kind of API a provider speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AiProviderKind {
    /// OpenAI's API (`https://api.openai.com/v1`).
    Openai,
    /// Anthropic's Messages API (`https://api.anthropic.com/v1`).
    Anthropic,
    /// Google's Gemini API (`https://generativelanguage.googleapis.com/v1beta`).
    Gemini,
    /// Ollama's OpenAI-compatible API (`http://127.0.0.1:11434/v1`).
    Ollama,
    /// Any server with OpenAI's Chat Completions and Embeddings API.
    OpenaiCompatible,
}

impl AiProviderKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Openai => "openai",
            Self::Anthropic => "anthropic",
            Self::Gemini => "gemini",
            Self::Ollama => "ollama",
            Self::OpenaiCompatible => "openai_compatible",
        }
    }

    /// The API's address when the document gives none.
    pub fn default_base_url(self) -> Option<&'static str> {
        match self {
            Self::Openai => Some("https://api.openai.com/v1"),
            Self::Anthropic => Some("https://api.anthropic.com/v1"),
            Self::Gemini => Some("https://generativelanguage.googleapis.com/v1beta"),
            Self::Ollama => Some("http://127.0.0.1:11434/v1"),
            Self::OpenaiCompatible => None,
        }
    }

    /// Whether calls need an API key.
    pub fn needs_key(self) -> bool {
        matches!(self, Self::Openai | Self::Anthropic | Self::Gemini)
    }

    /// Whether the provider has an embeddings API the gateway speaks.
    pub fn has_embeddings(self) -> bool {
        !matches!(self, Self::Anthropic)
    }
}

/// `ai_gateway.providers[]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AiProvider {
    pub id: String,
    pub kind: AiProviderKind,
    /// The API's root (`…/v1`); the kind's default when absent
    /// (required for `openai_compatible`). `https://`, or `http://` only
    /// with `allow_private_addresses` (and then only to non-public
    /// addresses).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// A file holding the API key (regular file, mode 0600 or 0400, read
    /// without following links). Required for openai, anthropic and gemini.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_file: Option<PathBuf>,
    /// PEM roots replacing the system's for this provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_bundle: Option<PathBuf>,
    /// Allow loopback, private and other non-public addresses (local
    /// servers such as Ollama).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_private_addresses: bool,
    /// TCP and TLS connection (100-60000 ms).
    #[serde(default = "default_connect_ms")]
    pub connect_timeout_ms: u32,
    /// Until the answer's headers (1000-600000 ms).
    #[serde(default = "default_first_byte_ms")]
    pub first_byte_timeout_ms: u32,
    /// Between two chunks of the answer's body (1000-600000 ms).
    #[serde(default = "default_idle_ms")]
    pub idle_timeout_ms: u32,
    /// Calls in flight to this provider (1-10000); a full provider is
    /// skipped like an unavailable one.
    #[serde(default = "default_concurrency")]
    pub max_concurrency: u32,
}

fn default_connect_ms() -> u32 {
    5_000
}
fn default_first_byte_ms() -> u32 {
    120_000
}
fn default_idle_ms() -> u32 {
    120_000
}
fn default_concurrency() -> u32 {
    64
}

impl AiProvider {
    /// `base_url`, or the kind's default.
    pub fn base_url(&self) -> Option<&str> {
        self.base_url
            .as_deref()
            .or_else(|| self.kind.default_base_url())
    }
}

/// What a model can do (and therefore which requests it may serve).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Chat,
    Embeddings,
    Tools,
    Vision,
    Streaming,
    /// `response_format` JSON modes.
    Json,
}

impl Capability {
    pub fn name(self) -> &'static str {
        match self {
            Self::Chat => "chat",
            Self::Embeddings => "embeddings",
            Self::Tools => "tools",
            Self::Vision => "vision",
            Self::Streaming => "streaming",
            Self::Json => "json",
        }
    }
}

/// `ai_gateway.models[]`: a name clients use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AiModel {
    /// The name in requests (`model`) and in `GET /v1/models`.
    pub name: String,
    /// Only routes of this tenant may use the model; any route when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    pub capabilities: Vec<Capability>,
    /// Where it runs, by weight (1-1000).
    pub targets: Vec<ModelTarget>,
    /// Other models tried, in order, when no target answers (only those
    /// with every capability the request needs).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallbacks: Vec<String>,
    /// The output limit sent upstream when the request sets none, and
    /// the largest the request may set (1-10000000).
    #[serde(default = "default_max_output")]
    pub max_output_tokens: u32,
}

fn default_max_output() -> u32 {
    4_096
}

impl AiModel {
    pub fn can(&self, c: Capability) -> bool {
        self.capabilities.contains(&c)
    }
}

/// One place a model runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ModelTarget {
    pub provider: String,
    /// The provider's name for the model.
    pub model: String,
    #[serde(default = "one")]
    pub weight: u32,
}

fn one() -> u32 {
    1
}

/// `ai_gateway.pricing[]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ModelPricing {
    pub provider: String,
    /// The provider's model name.
    pub model: String,
    /// Price versions; the one with the latest `since` not after a
    /// request's time prices it.
    pub versions: Vec<PriceVersion>,
}

/// Prices per million tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PriceVersion {
    /// Unix seconds from which this version applies.
    pub since: u64,
    pub input: Money,
    pub output: Money,
    /// Cached prompt tokens; `input` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_input: Option<Money>,
    /// Where the prices come from, for people (at most 256 characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// What a budget limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum BudgetScope {
    /// An `api_gateway.consumers` id: all its keys and tokens.
    Consumer,
    /// An API key id.
    Key,
    /// A tenant: every AI route of it.
    Tenant,
}

impl BudgetScope {
    pub fn name(self) -> &'static str {
        match self {
            Self::Consumer => "consumer",
            Self::Key => "key",
            Self::Tenant => "tenant",
        }
    }
}

/// `ai_gateway.budgets[]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AiBudget {
    pub id: String,
    pub scope: BudgetScope,
    /// The consumer id, key id or tenant.
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_spend: Option<Money>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_spend: Option<Money>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_tokens: Option<u64>,
}

impl AiBudget {
    pub fn has_spend(&self) -> bool {
        self.daily_spend.is_some() || self.monthly_spend.is_some()
    }
}

/// The route action `{"type": "ai"}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AiRoute {
    /// The model names this route serves; every model the route's tenant
    /// may use when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<String>,
}

/// A model name: 1-128 characters of letters, digits and `._:/@-`.
pub fn is_model_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_MODEL_NAME
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/@-+".contains(&b))
}

impl Validator {
    pub(crate) fn ai_gateway(&mut self, c: &crate::GatewayConfig) {
        let ai_routes: Vec<usize> = c
            .routes
            .iter()
            .enumerate()
            .filter(|(_, r)| matches!(r.action, RouteAction::Ai(_)))
            .map(|(i, _)| i)
            .collect();
        let Some(a) = &c.ai_gateway else {
            for i in ai_routes {
                self.err(
                    format!("routes[{i}].action"),
                    "needs the top-level 'ai_gateway' section",
                );
            }
            return;
        };
        for (n, max, what) in [
            (a.providers.len(), MAX_PROVIDERS, "ai_gateway.providers"),
            (a.models.len(), MAX_MODELS, "ai_gateway.models"),
            (a.pricing.len(), MAX_PRICED_MODELS, "ai_gateway.pricing"),
            (a.budgets.len(), MAX_BUDGETS, "ai_gateway.budgets"),
        ] {
            if n > max {
                self.err(what, format!("{n} entries exceed the limit of {max}"));
                return;
            }
        }
        if a.currency.len() != 3 || !a.currency.bytes().all(|b| b.is_ascii_uppercase()) {
            self.err(
                "ai_gateway.currency",
                "must be a three-letter ISO 4217 code such as USD",
            );
        }
        if !(5..=3_600).contains(&a.flush_seconds) {
            self.err("ai_gateway.flush_seconds", "must be 5-3600");
        }
        let l = &a.limits;
        for (v, lo, hi, f) in [
            (l.max_request_bytes, 1_024, 32 << 20, "max_request_bytes"),
            (l.max_response_bytes, 1_024, 64 << 20, "max_response_bytes"),
            (l.max_event_bytes, 1_024, 8 << 20, "max_event_bytes"),
            (l.max_series, 10, 20_000, "max_series"),
        ] {
            if !(lo..=hi).contains(&v) {
                self.err(
                    format!("ai_gateway.limits.{f}"),
                    format!("must be {lo}-{hi}"),
                );
            }
        }

        let mut providers: BTreeMap<&str, &AiProvider> = BTreeMap::new();
        for (i, p) in a.providers.iter().enumerate() {
            let at = format!("ai_gateway.providers[{i}]");
            self.id(&format!("{at}.id"), &p.id);
            if providers.insert(p.id.as_str(), p).is_some() {
                self.err(format!("{at}.id"), format!("duplicate provider '{}'", p.id));
            }
            match p.base_url() {
                None => self.err(
                    format!("{at}.base_url"),
                    "is required for openai_compatible providers",
                ),
                Some(u) => {
                    if let Err(e) = check_base_url(u, p.allow_private_addresses) {
                        self.err(format!("{at}.base_url"), e);
                    }
                }
            }
            match &p.api_key_file {
                Some(f) => self.ai_file(&format!("{at}.api_key_file"), f),
                None if p.kind.needs_key() => self.err(
                    format!("{at}.api_key_file"),
                    format!("{} providers need an API key file", p.kind.name()),
                ),
                None => {}
            }
            if let Some(f) = &p.ca_bundle {
                self.ai_file(&format!("{at}.ca_bundle"), f);
            }
            for (v, lo, hi, f) in [
                (p.connect_timeout_ms, 100, 60_000, "connect_timeout_ms"),
                (
                    p.first_byte_timeout_ms,
                    1_000,
                    600_000,
                    "first_byte_timeout_ms",
                ),
                (p.idle_timeout_ms, 1_000, 600_000, "idle_timeout_ms"),
                (p.max_concurrency, 1, 10_000, "max_concurrency"),
            ] {
                if !(lo..=hi).contains(&v) {
                    self.err(format!("{at}.{f}"), format!("must be {lo}-{hi}"));
                }
            }
        }

        let mut models: BTreeMap<&str, &AiModel> = BTreeMap::new();
        for (i, m) in a.models.iter().enumerate() {
            let at = format!("ai_gateway.models[{i}]");
            if !is_model_name(&m.name) {
                self.err(
                    format!("{at}.name"),
                    "must be 1-128 characters of letters, digits and . _ : / @ - +",
                );
            }
            if models.insert(m.name.as_str(), m).is_some() {
                self.err(
                    format!("{at}.name"),
                    format!("duplicate model '{}'", m.name),
                );
            }
            if let Some(t) = &m.tenant {
                self.id(&format!("{at}.tenant"), t);
            }
            if m.capabilities.is_empty() {
                self.err(
                    format!("{at}.capabilities"),
                    "needs at least one capability",
                );
            }
            if m.capabilities.iter().collect::<BTreeSet<_>>().len() != m.capabilities.len() {
                self.err(format!("{at}.capabilities"), "lists a capability twice");
            }
            let chat_only = [
                Capability::Tools,
                Capability::Vision,
                Capability::Streaming,
                Capability::Json,
            ];
            if !m.can(Capability::Chat) && chat_only.iter().any(|c| m.can(*c)) {
                self.err(
                    format!("{at}.capabilities"),
                    "tools, vision, streaming and json need chat",
                );
            }
            if !(1..=MAX_OUTPUT_TOKENS).contains(&m.max_output_tokens) {
                self.err(
                    format!("{at}.max_output_tokens"),
                    format!("must be 1-{MAX_OUTPUT_TOKENS}"),
                );
            }
            if m.targets.is_empty() || m.targets.len() > MAX_TARGETS {
                self.err(
                    format!("{at}.targets"),
                    format!("needs 1-{MAX_TARGETS} targets"),
                );
            }
            for (j, t) in m.targets.iter().enumerate() {
                let tp = format!("{at}.targets[{j}]");
                if !is_model_name(&t.model) {
                    self.err(
                        format!("{tp}.model"),
                        "must be 1-128 characters of letters, digits and . _ : / @ - +",
                    );
                }
                if !(1..=crate::bounds::MAX_WEIGHT).contains(&t.weight) {
                    self.err(
                        format!("{tp}.weight"),
                        format!("must be 1-{}", crate::bounds::MAX_WEIGHT),
                    );
                }
                match providers.get(t.provider.as_str()) {
                    None => self.err(
                        format!("{tp}.provider"),
                        format!("no ai_gateway.providers entry '{}'", t.provider),
                    ),
                    Some(p) => {
                        if m.can(Capability::Embeddings) && !p.kind.has_embeddings() {
                            self.err(
                                format!("{tp}.provider"),
                                format!(
                                    "{} providers have no embeddings API; remove the embeddings capability or the target",
                                    p.kind.name()
                                ),
                            );
                        }
                    }
                }
            }
            if m.fallbacks.len() > MAX_FALLBACKS {
                self.err(
                    format!("{at}.fallbacks"),
                    format!("at most {MAX_FALLBACKS} fallbacks"),
                );
            }
        }
        for (i, m) in a.models.iter().enumerate() {
            let mut seen = BTreeSet::new();
            for (j, f) in m.fallbacks.iter().enumerate() {
                let at = format!("ai_gateway.models[{i}].fallbacks[{j}]");
                if f == &m.name {
                    self.err(&at, "a model cannot be its own fallback");
                } else if !seen.insert(f.as_str()) {
                    self.err(&at, format!("'{f}' is listed twice"));
                }
                match models.get(f.as_str()) {
                    None => self.err(&at, format!("no ai_gateway.models entry '{f}'")),
                    Some(fm) => {
                        if fm.tenant.is_some() && fm.tenant != m.tenant {
                            self.err(&at, format!("model '{f}' belongs to another tenant"));
                        }
                    }
                }
            }
        }

        let mut priced = BTreeSet::new();
        for (i, p) in a.pricing.iter().enumerate() {
            let at = format!("ai_gateway.pricing[{i}]");
            if !providers.contains_key(p.provider.as_str()) {
                self.err(
                    format!("{at}.provider"),
                    format!("no ai_gateway.providers entry '{}'", p.provider),
                );
            }
            if !is_model_name(&p.model) {
                self.err(format!("{at}.model"), "is not a model name");
            }
            if !priced.insert((p.provider.as_str(), p.model.as_str())) {
                self.err(
                    &at,
                    format!(
                        "'{}' of '{}' is priced twice; add a version instead",
                        p.model, p.provider
                    ),
                );
            }
            if p.versions.is_empty() || p.versions.len() > MAX_PRICE_VERSIONS {
                self.err(
                    format!("{at}.versions"),
                    format!("needs 1-{MAX_PRICE_VERSIONS} versions"),
                );
            }
            let mut since = BTreeSet::new();
            for (j, v) in p.versions.iter().enumerate() {
                if !since.insert(v.since) {
                    self.err(
                        format!("{at}.versions[{j}].since"),
                        "two versions start at the same time",
                    );
                }
                if v.note
                    .as_ref()
                    .is_some_and(|n| n.chars().count() > 256 || n.chars().any(char::is_control))
                {
                    self.err(
                        format!("{at}.versions[{j}].note"),
                        "at most 256 characters, no control characters",
                    );
                }
            }
        }

        let consumers: BTreeSet<&str> = c
            .api_gateway
            .iter()
            .flat_map(|g| g.consumers.iter().map(|c| c.id.as_str()))
            .collect();
        let keys: BTreeSet<&str> = c
            .api_gateway
            .iter()
            .flat_map(|g| g.consumers.iter())
            .flat_map(|c| c.api_keys.iter().map(|k| k.id.as_str()))
            .collect();
        let mut budget_ids = BTreeSet::new();
        let mut budget_subjects = BTreeSet::new();
        for (i, b) in a.budgets.iter().enumerate() {
            let at = format!("ai_gateway.budgets[{i}]");
            self.id(&format!("{at}.id"), &b.id);
            if !budget_ids.insert(b.id.as_str()) {
                self.err(format!("{at}.id"), format!("duplicate budget '{}'", b.id));
            }
            if !budget_subjects.insert((b.scope, b.subject.as_str())) {
                self.err(
                    format!("{at}.subject"),
                    format!(
                        "{} '{}' has two budgets; use one",
                        b.scope.name(),
                        b.subject
                    ),
                );
            }
            let known = match b.scope {
                BudgetScope::Consumer => consumers.contains(b.subject.as_str()),
                BudgetScope::Key => keys.contains(b.subject.as_str()),
                BudgetScope::Tenant => is_valid_id(&b.subject),
            };
            if !known {
                self.err(
                    format!("{at}.subject"),
                    match b.scope {
                        BudgetScope::Consumer => {
                            format!("no api_gateway.consumers entry '{}'", b.subject)
                        }
                        BudgetScope::Key => format!("no API key with id '{}'", b.subject),
                        BudgetScope::Tenant => "is not a tenant id".to_owned(),
                    },
                );
            }
            if !b.has_spend() && b.daily_tokens.is_none() && b.monthly_tokens.is_none() {
                self.err(
                    &at,
                    "needs at least one of daily_spend, monthly_spend, daily_tokens, monthly_tokens",
                );
            }
            for (v, f) in [
                (b.daily_tokens, "daily_tokens"),
                (b.monthly_tokens, "monthly_tokens"),
            ] {
                if v.is_some_and(|v| !(1..=MAX_TOKENS_LIMIT).contains(&v)) {
                    self.err(format!("{at}.{f}"), format!("must be 1-{MAX_TOKENS_LIMIT}"));
                }
            }
        }

        for i in ai_routes {
            let r = &c.routes[i];
            let RouteAction::Ai(ai) = &r.action else {
                continue;
            };
            let p = format!("routes[{i}]");
            if !r.middlewares.api_auth() {
                self.err(
                    format!("{p}.middlewares"),
                    "AI routes need api_key, jwt, introspection or oidc (an open endpoint spends the operator's money for anyone)",
                );
            }
            if r.middlewares.cache.is_some() {
                self.err(
                    format!("{p}.middlewares.cache"),
                    "AI answers are never cached",
                );
            }
            if r.middlewares.compress {
                self.err(
                    format!("{p}.middlewares.compress"),
                    "would hold back streamed answers; not on AI routes",
                );
            }
            if ai.models.len() > MAX_ROUTE_MODELS {
                self.err(
                    format!("{p}.action.models"),
                    format!("at most {MAX_ROUTE_MODELS} models"),
                );
            }
            for (j, name) in ai.models.iter().enumerate() {
                match models.get(name.as_str()) {
                    None => self.err(
                        format!("{p}.action.models[{j}]"),
                        format!("no ai_gateway.models entry '{name}'"),
                    ),
                    Some(m) if m.tenant.as_ref().is_some_and(|t| t != &r.tenant) => self.err(
                        format!("{p}.action.models[{j}]"),
                        format!("model '{name}' belongs to another tenant"),
                    ),
                    Some(_) => {}
                }
            }
        }
    }

    /// An absolute path of at most 1024 bytes.
    fn ai_file(&mut self, at: &str, path: &std::path::Path) {
        if !path.is_absolute() || path.as_os_str().len() > 1_024 {
            self.err(at, "must be an absolute path of at most 1024 bytes");
        }
    }
}

/// `https://host[:port][/path]`, or `http://` when `allow_private` (the
/// gateway then also refuses public addresses at connect time). No query,
/// user information or fragment.
pub fn check_base_url(url: &str, allow_private: bool) -> Result<(), String> {
    if let Some(rest) = url.strip_prefix("http://") {
        if !allow_private {
            return Err(
                "http:// only with allow_private_addresses (local servers); use https://".into(),
            );
        }
        crate::api_gateway::check_https_url(&format!("https://{rest}"))?;
    } else {
        crate::api_gateway::check_https_url(url)?;
    }
    if url.contains('?') {
        return Err("must not have a query".into());
    }
    Ok(())
}

#[cfg(all(test, feature = "ai-gateway"))]
mod tests {
    use super::*;
    use crate::GatewayConfig;
    use serde_json::{Value, json};

    #[test]
    fn money_parses_exactly_and_prints_back() {
        for (s, micros, back) in [
            ("0", 0, "0.00"),
            ("1", 1_000_000, "1.00"),
            ("2.5", 2_500_000, "2.50"),
            ("0.000150", 150, "0.00015"),
            ("12.345678", 12_345_678, "12.345678"),
        ] {
            let m = Money::parse(s).expect(s);
            assert_eq!(m.micros(), micros, "{s}");
            assert_eq!(m.to_string(), back, "{s}");
            assert_eq!(Money::parse(&m.to_string()), Ok(m));
        }
        for bad in [
            "",
            ".5",
            "1.",
            "-1",
            "1.2345678",
            "1e3",
            "1,5",
            " 1",
            "99999999999",
        ] {
            assert!(Money::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(format_nanos(1_500_000_000), "1.50");
        assert_eq!(format_nanos(1), "0.000000001");
        let v: Money = serde_json::from_value(json!("3.00")).expect("json");
        assert_eq!(serde_json::to_value(v).expect("json"), json!("3.00"));
        assert!(serde_json::from_value::<Money>(json!(3)).is_err());
    }

    fn doc(ai: Value, route_mw: Value) -> Value {
        json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:8080", "protocol": "http"}],
            "routes": [{"id": "ai", "tenant": "t", "listeners": ["web"], "hosts": ["ai.test"],
                        "middlewares": route_mw, "action": {"type": "ai", "models": ["smart"]}}],
            "api_gateway": {"consumers": [{"id": "acme", "name": "Acme", "api_keys": [
                {"id": "0123456789abcdef", "hash": format!("sha256:{}", "a".repeat(64))}]}]},
            "ai_gateway": ai
        })
    }

    fn good_ai() -> Value {
        json!({
            "providers": [
                {"id": "oai", "kind": "openai", "api_key_file": "/etc/gw/openai.key"},
                {"id": "claude", "kind": "anthropic", "api_key_file": "/etc/gw/anthropic.key"},
                {"id": "local", "kind": "ollama", "allow_private_addresses": true}
            ],
            "models": [
                {"name": "smart", "capabilities": ["chat", "streaming", "tools"],
                 "targets": [{"provider": "oai", "model": "gpt-4o", "weight": 3},
                             {"provider": "claude", "model": "claude-sonnet-4-5"}],
                 "fallbacks": ["cheap"]},
                {"name": "cheap", "capabilities": ["chat", "streaming"],
                 "targets": [{"provider": "local", "model": "llama3.1:8b"}]},
                {"name": "embed", "capabilities": ["embeddings"],
                 "targets": [{"provider": "oai", "model": "text-embedding-3-small"}]}
            ],
            "pricing": [{"provider": "oai", "model": "gpt-4o", "versions": [
                {"since": 0, "input": "2.50", "output": "10.00", "cached_input": "1.25"}]}],
            "budgets": [
                {"id": "acme", "scope": "consumer", "subject": "acme", "monthly_spend": "100"},
                {"id": "key", "scope": "key", "subject": "0123456789abcdef", "daily_tokens": 100000},
                {"id": "tenant-t", "scope": "tenant", "subject": "t", "daily_spend": "50.5"}
            ]
        })
    }

    fn errors(v: Value) -> Vec<String> {
        let c: GatewayConfig = serde_json::from_value(v).expect("parses");
        match c.validate() {
            Ok(()) => Vec::new(),
            Err(e) => {
                e.0.iter()
                    .map(|e| format!("{}: {}", e.path, e.message))
                    .collect()
            }
        }
    }

    #[test]
    fn a_complete_section_is_valid_and_round_trips() {
        let v = doc(good_ai(), json!({"api_key": {}}));
        assert_eq!(errors(v.clone()), Vec::<String>::new());
        let c: GatewayConfig = serde_json::from_value(v).expect("parses");
        let back: GatewayConfig =
            serde_json::from_value(serde_json::to_value(&c).expect("json")).expect("parses");
        assert_eq!(back, c);
        let users: Vec<String> = c
            .module_users(crate::ModuleId::AiGateway)
            .into_iter()
            .map(|u| u.path)
            .collect();
        assert_eq!(users, ["ai_gateway", "routes[0].action"]);
    }

    #[test]
    fn ai_routes_need_authentication_and_no_cache_or_compression() {
        let e = errors(doc(good_ai(), json!({})));
        assert!(
            e.iter()
                .any(|e| e.starts_with("routes[0].middlewares: AI routes need")),
            "{e:?}"
        );
        let e = errors(doc(good_ai(), json!({"api_key": {}, "compress": true})));
        assert!(
            e.iter()
                .any(|e| e.starts_with("routes[0].middlewares.compress")),
            "{e:?}"
        );
        let mut v = doc(good_ai(), json!({"api_key": {}}));
        v.as_object_mut().expect("obj").remove("ai_gateway");
        let e = errors(v);
        assert!(
            e.contains(&"routes[0].action: needs the top-level 'ai_gateway' section".to_owned()),
            "{e:?}"
        );
    }

    #[test]
    fn providers_are_checked() {
        let mut ai = good_ai();
        ai["providers"] = json!([
            {"id": "oai", "kind": "openai"},
            {"id": "claude", "kind": "anthropic", "api_key_file": "relative.key"},
            {"id": "local", "kind": "ollama"},
            {"id": "compat", "kind": "openai_compatible"},
            {"id": "plain", "kind": "openai_compatible", "base_url": "https://u:p@x.test/v1"},
            {"id": "slow", "kind": "ollama", "allow_private_addresses": true, "max_concurrency": 0}
        ]);
        let e = errors(doc(ai, json!({"api_key": {}})));
        for want in [
            "ai_gateway.providers[0].api_key_file: openai providers need an API key file",
            "ai_gateway.providers[1].api_key_file: must be an absolute path",
            "ai_gateway.providers[2].base_url: http:// only with allow_private_addresses",
            "ai_gateway.providers[3].base_url: is required for openai_compatible providers",
            "ai_gateway.providers[4].base_url: must not contain user information",
            "ai_gateway.providers[5].max_concurrency: must be 1-10000",
        ] {
            assert!(e.iter().any(|x| x.starts_with(want)), "{want}: {e:?}");
        }
    }

    #[test]
    fn models_pricing_and_budgets_are_checked() {
        let mut ai = good_ai();
        ai["models"] = json!([
            {"name": "smart", "capabilities": ["chat"], "targets": [{"provider": "nope", "model": "x"}],
             "fallbacks": ["smart", "missing"]},
            {"name": "embed", "capabilities": ["embeddings"],
             "targets": [{"provider": "claude", "model": "claude-x"}]},
            {"name": "bad name!", "capabilities": ["streaming"], "targets": []}
        ]);
        ai["pricing"] = json!([
            {"provider": "oai", "model": "gpt-4o", "versions": [
                {"since": 5, "input": "1", "output": "2"}, {"since": 5, "input": "1", "output": "3"}]},
            {"provider": "oai", "model": "gpt-4o", "versions": [{"since": 0, "input": "1", "output": "1"}]}
        ]);
        ai["budgets"] = json!([
            {"id": "b", "scope": "consumer", "subject": "ghost", "daily_spend": "1"},
            {"id": "c", "scope": "key", "subject": "ffffffffffffffff", "daily_tokens": 1},
            {"id": "d", "scope": "tenant", "subject": "t"}
        ]);
        let e = errors(doc(ai, json!({"api_key": {}})));
        for want in [
            "ai_gateway.models[0].targets[0].provider: no ai_gateway.providers entry 'nope'",
            "ai_gateway.models[0].fallbacks[0]: a model cannot be its own fallback",
            "ai_gateway.models[0].fallbacks[1]: no ai_gateway.models entry 'missing'",
            "ai_gateway.models[1].targets[0].provider: anthropic providers have no embeddings API",
            "ai_gateway.models[2].name: must be",
            "ai_gateway.models[2].capabilities: tools, vision, streaming and json need chat",
            "ai_gateway.models[2].targets: needs 1-8 targets",
            "ai_gateway.pricing[0].versions[1].since: two versions start at the same time",
            "ai_gateway.pricing[1]: 'gpt-4o' of 'oai' is priced twice",
            "ai_gateway.budgets[0].subject: no api_gateway.consumers entry 'ghost'",
            "ai_gateway.budgets[1].subject: no API key with id 'ffffffffffffffff'",
            "ai_gateway.budgets[2]: needs at least one of",
        ] {
            assert!(e.iter().any(|x| x.starts_with(want)), "{want}: {e:?}");
        }
    }

    #[test]
    fn tenants_confine_models() {
        let mut ai = good_ai();
        ai["models"][0]["tenant"] = json!("other");
        let e = errors(doc(ai, json!({"api_key": {}})));
        assert!(
            e.iter().any(|x| x == "routes[0].action.models[0]: model 'smart' belongs to another tenant"),
            "{e:?}"
        );
    }

    #[test]
    fn disabling_the_module_names_its_users() {
        let mut v = doc(good_ai(), json!({"api_key": {}}));
        v["modules"] = json!({"ai_gateway": {"enabled": false}});
        let e = errors(v);
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(
            e[0].starts_with("modules.ai_gateway: ai_gateway is disabled but the configuration uses it: ai_gateway (3 providers, 3 models, 3 budgets), routes[0].action (route 'ai')"),
            "{e:?}"
        );
        // Following a disabled api_gateway, it is reported as disabled too.
        let mut v = doc(good_ai(), json!({"api_key": {}}));
        v["modules"] = json!({"api_gateway": {"enabled": false}});
        let e = errors(v);
        assert!(
            e.iter()
                .any(|x| x.starts_with("modules.ai_gateway: ai_gateway is disabled but")),
            "{e:?}"
        );
    }
}
