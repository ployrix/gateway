//! The provider's loop: list the containers, build the document, apply it
//! when it changed; then follow the event stream (a burst of events is one
//! resync) with a full resync every minute, and reconnect with backoff when
//! Docker cannot be reached. The last applied document stays live while
//! Docker is away.

use super::client::Endpoint;
use super::merge::{self, Report, State};
use crate::Gateway;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;

const RESYNC: Duration = Duration::from_secs(60);
const DEBOUNCE: Duration = Duration::from_millis(300);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// How often a catalog is read again (Consul and Nomad).
const CATALOG_POLL: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub struct Provider {
    pub endpoint: Endpoint,
    pub settings: merge::Settings,
    /// `--config`, `--proxy` or an empty document: always wins. A new
    /// value (SIGHUP re-read the file) is merged at once.
    pub base: tokio::sync::watch::Receiver<Value>,
    /// The base when it is the last known good document (the file could
    /// not be used at start). While `base` is still this document, every
    /// document built on it is checked with the rules for stored documents
    /// ([`ployrix_gateway_config::GatewayConfig::validate_stored`]): what
    /// an earlier release accepted there (a route named `none`) must not
    /// stop container changes from being routed. The provider's own routes
    /// (`docker-…`) never need those rules. A new base (SIGHUP re-read the
    /// file) is a new write and checked as one.
    pub stored_base: Option<Value>,
    /// What the gateway left out of the last known good document when it
    /// read `stored_base` from it (`stored_base` is already without those
    /// parts). Every document built on that base is applied with this
    /// list, so the stored file is not rewritten without them and
    /// `/status` keeps reporting them. Dropped, with `stored_base`, when
    /// the base changes.
    pub stored_left_out: Vec<ployrix_gateway_config::modules::ModuleUse>,
    /// Read Swarm services (their labels, reached at their virtual IP)
    /// instead of containers.
    pub swarm: bool,
    /// Read a Consul or Nomad catalog at `endpoint` instead of Docker.
    pub catalog: Option<super::catalog::Catalog>,
}

struct Run {
    p: Provider,
    gw: Arc<Gateway>,
    applied: Option<Value>,
    reported: BTreeMap<String, String>,
    connected: bool,
    last_sync: Option<u64>,
    last_error: Option<String>,
    reports: Vec<Report>,
    /// Every container seen, for the management panel (no labels beyond
    /// Compose's and the opt-in; `docker::inventory`).
    seen: Vec<super::inventory::Seen>,
    /// The advice to rename what only a stored document may hold was
    /// logged (once per run, not at every resync).
    advised: bool,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Run {
    fn publish(&self) {
        self.gw.set_provider_report(
            "docker",
            json!({
                "endpoint": self.p.endpoint.to_string(),
                "mode": match (&self.p.catalog, self.p.swarm) {
                    (Some(c), _) => c.kind.label().to_ascii_lowercase(),
                    (None, true) => "swarm".into(),
                    (None, false) => "containers".into(),
                },
                "connected": self.connected,
                "last_sync_unix": self.last_sync,
                "last_error": self.last_error,
                "containers": self.reports,
                "discovered": self.seen,
            }),
        );
    }

    fn failed(&mut self, e: String) {
        if self.connected || self.last_error.as_deref() != Some(e.as_str()) {
            tracing::warn!(error = %e, "Docker provider: the last routes stay live");
        }
        self.connected = false;
        self.last_error = Some(e);
        self.publish();
    }

    async fn sync(&mut self) -> Result<(), String> {
        let containers = if let Some(c) = &self.p.catalog {
            c.list(&self.p.endpoint).await?
        } else if self.p.swarm {
            self.p.endpoint.services().await?
        } else {
            self.p.endpoint.containers().await?
        };
        let base = self.p.base.borrow().clone();
        let stored = self.p.stored_base.as_ref() == Some(&base);
        let settings = self.p.settings.clone();
        // Validation is CPU work: off the async workers.
        let ((doc, reports), containers) = tokio::task::spawn_blocking(move || {
            (
                merge::build_on(&base, stored, &containers, &settings),
                containers,
            )
        })
        .await
        .map_err(|e| format!("merging the labels: {e}"))?;
        // Each container's outcome is logged once, when it changes.
        let now_set: BTreeMap<String, String> = reports
            .iter()
            .map(|r| {
                let what = match &r.state {
                    State::Routed => format!("routed {}", r.hosts.join(",")),
                    State::Refused => format!("refused {}", r.reason.as_deref().unwrap_or("")),
                };
                (r.id.clone(), what)
            })
            .collect();
        for r in &reports {
            if self.reported.get(&r.id) == now_set.get(&r.id) {
                continue;
            }
            match r.state {
                State::Routed => {
                    tracing::info!(container = %r.container, hosts = %r.hosts.join(","), target = r.target.as_deref().unwrap_or(""), "Docker provider: routed")
                }
                State::Refused => {
                    tracing::warn!(container = %r.container, reason = r.reason.as_deref().unwrap_or(""), "Docker provider: container refused")
                }
            }
        }
        self.reported = now_set;
        self.connected = true;
        self.last_sync = Some(now());
        self.seen = super::inventory::inventory(&containers, &reports, &self.p.settings);
        self.reports = reports;
        if self.applied.as_ref() != Some(&doc) {
            let bytes = doc.to_string();
            let (cfg, mut left_out) = if stored {
                ployrix_gateway_config::GatewayConfig::from_stored_json(bytes.as_bytes())
            } else {
                ployrix_gateway_config::GatewayConfig::from_json(bytes.as_bytes())
                    .map(|cfg| (cfg, Vec::new()))
            }
            .map_err(|e| format!("built document refused: {e}"))?;
            if stored && !self.advised && cfg.validate().is_err() {
                self.advised = true;
                tracing::warn!(
                    "Docker provider: the base is the last known good configuration, which holds something new writes may no longer have (see the configuration warnings, e.g. a route named `none`); the containers are routed on top of it, but fix --config (rename such routes) so the file can be used again"
                );
            }
            // The certificates the labels added (not the base document's
            // own) share a limit on the ACME orders they may start.
            #[cfg(feature = "acme")]
            self.gw
                .set_label_certificates(label_certificates(&self.p.base.borrow(), &doc));
            let applied = if stored {
                self.gw
                    .apply_stored(crate::control::StoredConfig {
                        config: cfg,
                        left_out: {
                            let mut all = self.p.stored_left_out.clone();
                            all.append(&mut left_out);
                            all
                        },
                    })
                    .await
            } else {
                self.gw.apply(cfg).await
            };
            match applied {
                Ok(_) => {
                    self.applied = Some(doc);
                    self.last_error = None;
                }
                Err(e) => {
                    // Not a connection problem: keep following events.
                    self.last_error = Some(format!("not applied: {e}"));
                    tracing::warn!(error = %e, "Docker provider: the new routes were not applied; the previous ones stay live");
                }
            }
        } else {
            self.last_error = None;
        }
        self.publish();
        Ok(())
    }
}

/// Names of `doc`'s ACME certificates that `base` does not have.
#[cfg(feature = "acme")]
fn label_certificates(base: &Value, doc: &Value) -> std::collections::HashSet<String> {
    let names = |v: &Value| -> std::collections::HashSet<String> {
        v.pointer("/acme/certificates")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|c| c.get("name").and_then(Value::as_str).map(str::to_owned))
            .collect()
    };
    let own = names(base);
    names(doc)
        .into_iter()
        .filter(|n| !own.contains(n))
        .collect()
}

/// Runs until the process ends.
pub async fn run(p: Provider, gw: Arc<Gateway>) {
    tracing::info!(endpoint = %p.endpoint, source = match (&p.catalog, p.swarm) {
        (Some(c), _) => c.kind.label(),
        (None, true) => "Swarm services",
        (None, false) => "containers",
    }, "label provider: reading");
    if let Some(c) = &p.catalog
        && c.token_file.is_some()
        && p.endpoint.is_plain()
    {
        tracing::warn!(endpoint = %p.endpoint, "label provider: the catalog token is sent over plain HTTP (use https:// with --catalog-tls-ca)");
    }
    if p.endpoint.is_plain_remote() {
        tracing::warn!(endpoint = %p.endpoint, "label provider: plain TCP to a public address; anyone on the path can change the labels or tags it reads (use TLS, or keep the API on a private network)");
    }
    if p.settings.allow_hosts.is_empty() {
        tracing::info!(
            "Docker provider: any host name may be claimed by a labelled container (--docker-allow-host limits them)"
        );
    }
    let mut r = Run {
        p,
        gw,
        applied: None,
        reported: BTreeMap::new(),
        connected: false,
        last_sync: None,
        last_error: None,
        reports: Vec::new(),
        seen: Vec::new(),
        advised: false,
    };
    r.publish();
    let mut backoff = Duration::from_secs(1);
    let mut base_open = true;
    loop {
        if let Err(e) = r.sync().await {
            r.failed(e);
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(MAX_BACKOFF);
            continue;
        }
        backoff = Duration::from_secs(1);
        let notify = Arc::new(Notify::new());
        let n = notify.clone();
        let ep = r.p.endpoint.clone();
        let polled = r.p.catalog.is_some();
        let mut events = tokio::spawn(async move {
            if !polled {
                return ep.events(|| n.notify_one()).await;
            }
            // Catalogs are read again on a timer.
            loop {
                tokio::time::sleep(CATALOG_POLL).await;
                n.notify_one();
            }
        });
        // None: the stream went quiet and is simply reopened.
        let error: Option<String> = loop {
            tokio::select! {
                _ = notify.notified() => {
                    // One resync for a burst (a compose up starts many).
                    tokio::time::sleep(DEBOUNCE).await;
                }
                _ = tokio::time::sleep(RESYNC) => {}
                changed = r.p.base.changed(), if base_open => {
                    // The sender gone means the base can no longer change.
                    base_open = changed.is_ok();
                    // A new base (SIGHUP re-read the file) replaces the last
                    // known good document for good, even when it has the
                    // same content (the stored one with the left-out parts
                    // removed): what is built on it is a new write, applied
                    // at once, with nothing left out.
                    if base_open && r.p.stored_base.take().is_some() {
                        r.p.stored_left_out.clear();
                        r.applied = None;
                    }
                }
                ended = &mut events => {
                    break match ended {
                        Ok(Err(e)) => Some(e),
                        Ok(Ok(())) => None,
                        Err(e) => Some(format!("event task: {e}")),
                    };
                }
            }
            if let Err(e) = r.sync().await {
                events.abort();
                break Some(e);
            }
        };
        if let Some(e) = error {
            r.failed(e);
            tokio::time::sleep(backoff).await;
        }
    }
}
