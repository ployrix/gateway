//! Route Inspector: which route the running configuration gives a request,
//! answered by the live snapshot's own routers ([`crate::router::Router::find`],
//! the lookup the request path uses), so the answer is what traffic gets.
//! Read-only; nothing here is on the request path.

use crate::snapshot::Snapshot;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use ployrix_gateway_config::ListenerProtocol;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Most request headers a question may carry.
const MAX_HEADERS: usize = 32;
/// Longest path, host or header value accepted.
const MAX_LEN: usize = 8 * 1024;

/// A request to explain (`POST /explain`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Question {
    /// Only this listener; every HTTP listener when absent.
    #[serde(default)]
    pub listener: Option<String>,
    /// `Host` (or `:authority`), with or without a port.
    pub host: String,
    #[serde(default = "get")]
    pub method: String,
    /// Path, starting with `/`, and the query if routes match on it.
    pub path: String,
    /// Request headers that routes may match on.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

fn get() -> String {
    "GET".into()
}

/// The routes each listener picks for `q`, or why the question is not one.
pub fn explain(snap: &Snapshot, q: &Question) -> Result<Value, String> {
    if q.path.len() > MAX_LEN || q.host.len() > MAX_LEN {
        return Err("host and path: at most 8 KiB".into());
    }
    if !q.path.starts_with('/') {
        return Err("path: must start with /".into());
    }
    let target = q.path.split('#').next().unwrap_or("/");
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    let method = Method::from_bytes(q.method.as_bytes())
        .map_err(|_| "method: not a valid HTTP method".to_owned())?;
    let host = crate::host::normalize(&q.host)
        .map_err(|_| "host: not a valid host name or address".to_owned())?;
    if q.headers.len() > MAX_HEADERS {
        return Err(format!("headers: at most {MAX_HEADERS}"));
    }
    let mut headers = HeaderMap::new();
    for (k, v) in &q.headers {
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|_| format!("headers: {k:?} is not a header name"))?;
        if v.len() > MAX_LEN {
            return Err("headers: values of at most 8 KiB".into());
        }
        let value = HeaderValue::from_str(v)
            .map_err(|_| format!("headers: the value of {k} is not valid"))?;
        headers.append(name, value);
    }
    if let Some(l) = &q.listener
        && !snap.listeners.contains_key(l.as_str())
    {
        return Err(format!("listener: no listener {l}"));
    }
    let challenge = method == Method::GET && path.starts_with(crate::acme::CHALLENGE_PREFIX);
    let mut names: Vec<&str> = snap
        .listeners
        .keys()
        .map(|k| &**k)
        .filter(|k| q.listener.as_deref().is_none_or(|l| l == *k))
        .collect();
    names.sort_unstable();
    let listeners: Vec<Value> = names
        .into_iter()
        .filter_map(|name| {
            let t = snap.listeners.get(name)?;
            let protocol = match t.protocol {
                ListenerProtocol::Http => "http",
                ListenerProtocol::Https => "https",
                ListenerProtocol::Tcp => {
                    return Some(json!({"listener": name, "protocol": "tcp",
                    "note": "TCP listeners pick routes by TLS server name, not by HTTP request"}));
                }
                ListenerProtocol::Udp => {
                    return Some(json!({"listener": name, "protocol": "udp",
                    "note": "a UDP listener has one route, for every datagram"}));
                }
            };
            let route = t.router.find(&host, &method, path, query, &headers);
            Some(json!({
                "listener": name,
                "protocol": protocol,
                // Answered before routing on plain HTTP (ACME HTTP-01).
                "acme_challenge": challenge && protocol == "http",
                "route": route.map(|r| &*r.id),
                "tenant": route.map(|r| &*r.tenant),
            }))
        })
        .collect();
    Ok(json!({
        "generation": snap.generation,
        "host": host,
        "method": method.as_str(),
        "path": path,
        "listeners": listeners,
    }))
}
