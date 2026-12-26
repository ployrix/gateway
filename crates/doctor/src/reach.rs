//! Offline only: whether this host can open a TCP connection to the
//! document's upstream targets. Nothing is sent; the connection is closed
//! at once. A running gateway's own view (UPS-001) is better and is used
//! instead when the admin API is read.

use crate::finding::{Finding, Severity};
use crate::net::{Class, classify};
use ployrix_gateway_config::{GatewayConfig, HttpsAddress, HttpsHost, TargetAddress};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// Targets probed at most, and at once.
pub const MAX_TARGETS: usize = 256;
pub const CONCURRENCY: usize = 16;

async fn probe(addr: &TargetAddress, timeout: Duration) -> (Severity, String) {
    match addr {
        TargetAddress::Unix(p) => match std::fs::metadata(p) {
            #[cfg(unix)]
            Ok(m) if std::os::unix::fs::FileTypeExt::is_socket(&m.file_type()) => {
                (Severity::Passed, "socket present".into())
            }
            Ok(_) => (Severity::Warning, "exists but is not a socket".into()),
            Err(e) => (Severity::Warning, e.to_string()),
        },
        TargetAddress::Ip(a) => connect(*a, timeout).await,
        TargetAddress::Https(HttpsAddress {
            host: HttpsHost::Ip(ip),
            port,
        }) => connect(SocketAddr::new(*ip, *port), timeout).await,
        TargetAddress::Name { host, port }
        | TargetAddress::Https(HttpsAddress {
            host: HttpsHost::Name(host),
            port,
        }) => {
            let addrs =
                tokio::time::timeout(timeout, tokio::net::lookup_host((host.as_str(), *port)))
                    .await;
            match addrs {
                Ok(Ok(mut it)) => match it.next() {
                    Some(a) => connect(a, timeout).await,
                    None => (Severity::Unknown, "no address from this host's resolver".into()),
                },
                _ => (
                    Severity::Unknown,
                    "the name does not resolve here (a container name resolves only on its Docker network)".into(),
                ),
            }
        }
    }
}

async fn connect(a: SocketAddr, timeout: Duration) -> (Severity, String) {
    if classify(a.ip()) == Class::Forbidden {
        return (
            Severity::Unknown,
            format!("{a}: link-local or metadata address, not probed"),
        );
    }
    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(a)).await {
        Ok(Ok(_)) => (Severity::Passed, format!("{a} accepts connections")),
        Ok(Err(e)) => (Severity::Warning, format!("{a}: {e}")),
        Err(_) => (
            Severity::Warning,
            format!("{a}: no answer in {} s", timeout.as_secs()),
        ),
    }
}

/// One finding per target, at most [`MAX_TARGETS`].
pub async fn check(cfg: &GatewayConfig, timeout: Duration) -> Vec<Finding> {
    let sem = Arc::new(tokio::sync::Semaphore::new(CONCURRENCY));
    let mut set = tokio::task::JoinSet::new();
    let targets = cfg
        .upstreams
        .iter()
        .flat_map(|u| {
            u.targets
                .iter()
                .map(move |t| (u.id.clone(), t.address.clone()))
        })
        .take(MAX_TARGETS);
    for (n, (id, addr)) in targets.enumerate() {
        let sem = sem.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await;
            let (sev, ev) = probe(&addr, timeout).await;
            (n, id, sev, ev)
        });
    }
    let mut results = Vec::new();
    while let Some(r) = set.join_next().await {
        if let Ok(r) = r {
            results.push(r);
        }
    }
    results.sort_by_key(|r| r.0);
    results
        .into_iter()
        .map(|(_, id, sev, ev)| {
            let f = Finding::new("UPS-004", sev, format!("upstream {id}"), match sev {
                Severity::Passed => "target reachable from this host",
                Severity::Unknown => "target not checked from here",
                _ => "target not reachable from this host",
            })
            .evidence(ev);
            if sev == Severity::Warning {
                f.expected("every target accepting connections")
                    .explain("Requests the gateway sends to this target fail (measured from the host Doctor runs on, which is usually the gateway's).")
                    .fix("Start the application or correct the address; run Doctor against the admin API for the gateway's own view.")
            } else {
                f
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ups_004_closed_and_open_targets() {
        let open = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        // Kept, and not listening: a port that is let go may be another
        // test's a moment later.
        let held = tokio::net::TcpSocket::new_v4().expect("socket");
        held.bind("127.0.0.1:0".parse().expect("address"))
            .expect("bind");
        let closed = held.local_addr().expect("addr");
        let cfg = GatewayConfig::from_json(serde_json::json!({"version": 1, "upstreams": [
            {"id": "up", "tenant": "t", "targets": [{"address": open.local_addr().expect("addr").to_string()}]},
            {"id": "down", "tenant": "t", "targets": [{"address": closed.to_string()}]}]})
            .to_string().as_bytes()).expect("doc");
        let out = check(&cfg, Duration::from_secs(2)).await;
        assert_eq!(out.len(), 2);
        assert_eq!(
            (out[0].subject.as_str(), out[0].severity),
            ("upstream up", Severity::Passed)
        );
        assert_eq!(
            (out[1].subject.as_str(), out[1].severity),
            ("upstream down", Severity::Warning)
        );
    }
}
