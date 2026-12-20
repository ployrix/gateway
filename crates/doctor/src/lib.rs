//! Ployrix Doctor: read-only diagnostics of a gateway document, the
//! running gateway (through its admin API's read-only endpoints), the host
//! and the public names it serves.
//!
//! Doctor never changes anything: it reads files, `GET`s the admin API,
//! and makes bounded `GET` requests to names it is given. It runs outside
//! the data plane (in `ployrix-gateway-admin doctor`, and in the admin
//! process for the panel), never in the gateway's request path. Every
//! check and its finding ids are listed in `docs/DOCTOR.md`.

pub mod catalog;
pub mod certs;
pub mod config;
pub mod domain;
#[cfg(test)]
mod domain_tests;
pub mod finding;
pub mod fix;
pub mod host;
pub mod html;
pub mod live;
pub mod net;
pub mod probe;
pub mod reach;
pub mod remediation;
pub mod render;

pub use finding::{Area, Basis, Category, Finding, Report, Severity};

use ployrix_gateway_config::GatewayConfig;
use std::sync::Arc;
use std::time::Duration;

/// What one run looks at. Each part is optional; a run needs at least one.
#[derive(Debug, Default)]
pub struct Inputs {
    /// A document file: its label (the path) and contents.
    pub document: Option<(String, Vec<u8>)>,
    /// What the running gateway's admin API answered.
    pub live: Option<live::LiveData>,
    /// The running gateway's document (`GET /config`).
    pub live_document: Option<Vec<u8>>,
    /// Host facts, when Doctor runs on the gateway's host.
    pub host: Option<host::HostFacts>,
    /// Public names to probe from the outside.
    pub domains: Vec<String>,
    /// Probe the document's upstream targets from this host (offline).
    pub probe_upstreams: bool,
    /// Only checks of this area (`--security`, `--performance`).
    pub area: Option<Area>,
}

/// Names the gateway serves (routes, certificates, ACME), for the
/// private-address policy.
pub fn own_names(cfg: &GatewayConfig) -> Vec<String> {
    let mut v: Vec<String> = cfg
        .routes
        .iter()
        .flat_map(|r| r.hosts.iter().cloned())
        .chain(
            cfg.certificates
                .iter()
                .flat_map(|c| c.hosts.iter().cloned()),
        )
        .chain(
            cfg.acme
                .iter()
                .flat_map(|a| &a.certificates)
                .flat_map(|c| c.hosts.iter().cloned()),
        )
        .filter(|h| h != "*")
        .collect();
    v.sort();
    v.dedup();
    v
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Runs the checks the inputs allow, probing domains with `client` and
/// resolving names with `resolver`.
pub async fn run<R: net::Resolve + 'static>(
    inputs: Inputs,
    client: probe::Client,
    resolver: R,
    allow_private: bool,
) -> Report {
    let now = now_unix();
    let mut sources = Vec::new();
    let mut findings = Vec::new();
    let facts = inputs.host.clone().unwrap_or_default();

    // The document under examination: the file if given, else the live one.
    let mut doc: Option<GatewayConfig> = None;
    if let Some((label, bytes)) = &inputs.document {
        sources.push(format!("config ({label})"));
        match config::parse(bytes, label) {
            Ok(c) => doc = Some(c),
            Err(f) => findings.push(*f),
        }
    }
    let live_doc = inputs
        .live_document
        .as_ref()
        .and_then(|b| GatewayConfig::from_json(b).ok());
    if let Some(live) = &inputs.live {
        sources.push(format!("gateway ({})", live.endpoint));
        findings.extend(live::check(live, live_doc.as_ref().or(doc.as_ref()), now));
    }
    let examined = doc.as_ref().or(live_doc.as_ref());
    if let Some(cfg) = examined {
        let label = if doc.is_some() {
            inputs
                .document
                .as_ref()
                .map_or("document", |d| d.0.as_str())
        } else {
            "live document"
        };
        findings.extend(config::check(cfg, label, &facts));
        findings.extend(remediation::check(cfg));
        findings.extend(certs::check(cfg, now));
        if inputs.probe_upstreams && inputs.live.is_none() {
            findings.extend(reach::check(cfg, Duration::from_secs(2)).await);
        }
    }
    if inputs.host.is_some() {
        sources.push("host".into());
        findings.extend(host::check(examined, &facts));
    }
    if !inputs.domains.is_empty() {
        sources.push(format!("domains ({})", inputs.domains.len()));
        let mut own = examined.map(own_names).unwrap_or_default();
        own.extend(inputs.domains.iter().cloned());
        let dns = Arc::new(net::Pinned::new(
            resolver,
            net::Policy {
                allow_private,
                own_names: own,
            },
        ));
        let sem = Arc::new(tokio::sync::Semaphore::new(
            client.limits.concurrency.max(1),
        ));
        let mut set = tokio::task::JoinSet::new();
        for (n, d) in inputs.domains.iter().enumerate() {
            let (dns, client, sem, d) = (dns.clone(), client.clone(), sem.clone(), d.clone());
            set.spawn(async move {
                let _permit = sem.acquire_owned().await;
                (n, domain::check(&client, &dns, &d, now).await)
            });
        }
        let mut by_domain = Vec::new();
        while let Some(r) = set.join_next().await {
            if let Ok(r) = r {
                by_domain.push(r);
            }
        }
        by_domain.sort_by_key(|r| r.0);
        findings.extend(by_domain.into_iter().flat_map(|r| r.1));
    }
    if let Some(area) = inputs.area {
        findings.retain(|f| f.area == area);
    }
    Report::new(sources, findings, u64::try_from(now).unwrap_or(0))
}
