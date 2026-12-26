//! Traffic mirroring ([`ployrix_gateway_config::MirrorPolicy`]): a copy of
//! sampled requests goes to a second upstream in a task of its own. The
//! client only ever sees the primary answer, which never waits for the copy;
//! the copy's answer is read (bounded) and thrown away. Copies are capped in
//! number, carry no credentials and are never mirrored again.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, HOST};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request};
use http_body_util::BodyExt;
use prometheus_client::metrics::counter::Counter;

use crate::balancer::Tried;
use crate::client::Body;
use crate::snapshot::UpstreamRt;

/// Marks a mirrored copy; a request carrying it is never mirrored.
pub const MIRROR_HEADER: HeaderName = HeaderName::from_static("x-ployrix-mirror");

/// The most of a mirror's answer read before it is dropped.
const MAX_ANSWER_BYTES: usize = 1 << 20;

#[derive(Debug)]
struct Counters {
    sent: Counter,
    failed: Counter,
    timeout: Counter,
    busy: Counter,
    skipped: Counter,
}

/// A route's compiled mirror policy.
#[derive(Debug)]
pub struct MirrorRt {
    pub upstream: Arc<str>,
    percent: u64,
    methods: Box<[Method]>,
    pub body: bool,
    pub max_body: u64,
    include_query: bool,
    exclude: Box<[HeaderName]>,
    timeout: Duration,
    max_in_flight: u32,
    in_flight: Arc<AtomicU32>,
    seq: AtomicU64,
    counters: Arc<Counters>,
}

/// What [`MirrorRt::sample`] decided for one request.
#[derive(Debug)]
pub enum Sample {
    /// Not mirrored.
    No,
    /// Mirrored without a body.
    Bare,
    /// Mirrored with its body, which must be read first (its length is known
    /// and within the limit).
    WithBody,
}

impl MirrorRt {
    /// `identity`: headers the route's authentication sets on the request
    /// or reads a key from, which are not copied either. `key_in_query`: it
    /// reads one from the query string.
    pub fn new(
        p: &ployrix_gateway_config::MirrorPolicy,
        identity: &[&str],
        key_in_query: bool,
        route: &str,
        metrics: &crate::metrics::Metrics,
    ) -> Self {
        let mut exclude: Vec<HeaderName> = ployrix_gateway_config::MIRROR_ALWAYS_EXCLUDED
            .iter()
            .map(|h| HeaderName::from_static(h))
            .collect();
        exclude.extend(
            p.exclude_headers
                .iter()
                .map(String::as_str)
                .chain(identity.iter().copied())
                .filter_map(|h| HeaderName::from_bytes(h.as_bytes()).ok()),
        );
        // It holds the query string of the page before.
        if key_in_query || !p.include_query {
            exclude.push(http::header::REFERER);
        }
        Self {
            upstream: p.upstream.as_str().into(),
            percent: u64::from(p.percent.clamp(1, 100)),
            methods: p
                .methods
                .iter()
                .filter_map(|m| Method::from_bytes(m.as_bytes()).ok())
                .collect(),
            body: p.body,
            max_body: p.max_body_bytes,
            include_query: p.include_query,
            exclude: exclude.into_boxed_slice(),
            timeout: Duration::from_millis(p.timeout_ms),
            max_in_flight: p.max_in_flight.max(1),
            in_flight: Arc::new(AtomicU32::new(0)),
            seq: AtomicU64::new(0),
            counters: Arc::new(Counters {
                sent: metrics.mirror_counter(route, "sent"),
                failed: metrics.mirror_counter(route, "failed"),
                timeout: metrics.mirror_counter(route, "timeout"),
                busy: metrics.mirror_counter(route, "dropped_busy"),
                skipped: metrics.mirror_counter(route, "skipped"),
            }),
        }
    }

    /// Whether `req` is copied: its method is listed, it is not a copy
    /// itself, it falls in the sampled share, and a body (if any) can be
    /// copied whole.
    pub fn sample<B: http_body::Body>(&self, req: &Request<B>) -> Sample {
        if !self.methods.contains(req.method()) || req.headers().contains_key(MIRROR_HEADER) {
            return Sample::No;
        }
        // An even spread over the matching requests without a random source.
        if self.percent < 100 && self.seq.fetch_add(1, Ordering::Relaxed) % 100 >= self.percent {
            return Sample::No;
        }
        if req.body().is_end_stream() {
            return Sample::Bare;
        }
        let len = req
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        match len {
            Some(0) => Sample::Bare,
            Some(n) if self.body && n <= self.max_body => Sample::WithBody,
            // A body it may not copy: the copy would not be the same request.
            _ => {
                self.counters.skipped.inc();
                Sample::No
            }
        }
    }

    /// Sends a copy of the request described by `method`, `uri` and
    /// `headers` (as the route's checks left them, before what forwarding
    /// changes)
    /// with `body` to `up`, in a task of its own. Over `max_in_flight`
    /// copies, it is dropped.
    pub fn send(
        &self,
        up: &Arc<UpstreamRt>,
        client: std::net::IpAddr,
        method: &Method,
        uri: &http::Uri,
        headers: &HeaderMap,
        body: Option<Bytes>,
    ) {
        let in_flight = self.in_flight.clone();
        if in_flight
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < self.max_in_flight).then_some(n + 1)
            })
            .is_err()
        {
            self.counters.busy.inc();
            return;
        }
        let pq = match (self.include_query, uri.query()) {
            (true, Some(q)) => format!("{}?{q}", uri.path()),
            _ => uri.path().to_owned(),
        };
        let mut out_headers = HeaderMap::with_capacity(headers.len() + 1);
        for (name, value) in headers {
            if self.exclude.contains(name)
                || name == HOST
                || name == CONTENT_LENGTH
                || forwarding(name.as_str())
            {
                continue;
            }
            out_headers.append(name.clone(), value.clone());
        }
        crate::proxy::strip_hop_by_hop(&mut out_headers);
        out_headers.insert(MIRROR_HEADER, HeaderValue::from_static("1"));
        // Who the client is, as the gateway knows it: never what the
        // client claimed (X-Forwarded-For, X-Real-IP, Forwarded).
        if let Ok(v) = HeaderValue::from_str(&client.to_string()) {
            out_headers.insert(HeaderName::from_static("x-forwarded-for"), v.clone());
            out_headers.insert(HeaderName::from_static("x-real-ip"), v);
        }
        if let Some(host) = headers.get(HOST) {
            out_headers.insert(HOST, host.clone());
        }
        let up = up.clone();
        let method = method.clone();
        let counters = self.counters.clone();
        let timeout = self.timeout;
        tokio::spawn(async move {
            let _slot = Release(in_flight);
            let outcome =
                tokio::time::timeout(timeout, copy(&up, client, method, &pq, out_headers, body))
                    .await;
            match outcome {
                Ok(true) => counters.sent.inc(),
                Ok(false) => counters.failed.inc(),
                Err(_) => counters.timeout.inc(),
            };
        });
    }
}

/// Forwarding and identity headers a client could forge; the copy gets
/// the gateway's own (any spelling with `_` too: some servers fold it).
fn forwarding(name: &str) -> bool {
    let n = name.replace('_', "-");
    n.starts_with("x-forwarded-") || n == "x-real-ip" || n == "forwarded" || n == "x-client-ip"
}

/// Gives the copy's place back when its task ends, however it ends.
struct Release(Arc<AtomicU32>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// One copy: picks a target, sends, reads the answer (bounded). `true`
/// when an answer came back.
async fn copy(
    up: &UpstreamRt,
    client: std::net::IpAddr,
    method: Method,
    pq: &str,
    headers: HeaderMap,
    body: Option<Bytes>,
) -> bool {
    let Ok(pq) = http::uri::PathAndQuery::try_from(pq) else {
        return false;
    };
    let key = up.balancer.key(client, &headers, &pq.clone().into());
    let Some(attempt) = up.balancer.pick(key, &Tried::default()) else {
        return false;
    };
    let addr = attempt.address.clone();
    let uri = if up.h2 {
        let mut parts = http::uri::Parts::default();
        parts.scheme = Some(http::uri::Scheme::HTTP);
        let Some(authority) = attempt.authority(&up.balancer) else {
            return false;
        };
        parts.authority = Some(authority);
        parts.path_and_query = Some(pq);
        match http::Uri::from_parts(parts) {
            Ok(u) => u,
            Err(_) => return false,
        }
    } else {
        http::Uri::from(pq)
    };
    let mut req = Request::new(match body {
        Some(b) => Body::Full(Box::new(http_body_util::Full::new(b))),
        None => Body::Empty,
    });
    *req.method_mut() = method;
    *req.uri_mut() = uri;
    *req.version_mut() = if up.h2 {
        http::Version::HTTP_2
    } else {
        http::Version::HTTP_11
    };
    *req.headers_mut() = headers;
    match up
        .client
        .request_upstream_at(&addr, req, std::time::Instant::now(), &mut false)
        .await
    {
        Ok(resp) => {
            attempt.count(resp.status());
            let mut body = resp.into_body();
            let mut read = 0usize;
            while let Some(frame) = body.frame().await {
                match frame {
                    Ok(f) => {
                        if let Some(d) = f.data_ref() {
                            read += d.len();
                            if read > MAX_ANSWER_BYTES {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            true
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(json: serde_json::Value) -> MirrorRt {
        let p: ployrix_gateway_config::MirrorPolicy = serde_json::from_value(json).expect("policy");
        MirrorRt::new(&p, &[], false, "r", &crate::metrics::Metrics::new())
    }

    fn req(method: Method, len: Option<u64>) -> Request<Body> {
        let body = match len {
            None => Body::Empty,
            Some(n) => Body::Full(Box::new(http_body_util::Full::new(Bytes::from(vec![
                b'x';
                usize::try_from(n).expect("len")
            ])))),
        };
        let mut r = Request::new(body);
        *r.method_mut() = method;
        if let Some(n) = len {
            r.headers_mut().insert(CONTENT_LENGTH, HeaderValue::from(n));
        }
        r
    }

    #[test]
    fn samples_only_listed_methods_and_never_copies() {
        let m = policy(serde_json::json!({"upstream": "b", "percent": 100}));
        assert!(matches!(m.sample(&req(Method::GET, None)), Sample::Bare));
        assert!(matches!(m.sample(&req(Method::POST, None)), Sample::No));
        let mut copy = req(Method::GET, None);
        copy.headers_mut()
            .insert(MIRROR_HEADER, HeaderValue::from_static("1"));
        assert!(matches!(m.sample(&copy), Sample::No), "no loops");
    }

    #[test]
    fn a_body_is_copied_only_when_allowed_and_small() {
        let m = policy(serde_json::json!({
            "upstream": "b", "percent": 100, "methods": ["POST"], "allow_writes": true
        }));
        assert!(matches!(m.sample(&req(Method::POST, Some(10))), Sample::No));
        let m = policy(serde_json::json!({
            "upstream": "b", "percent": 100, "methods": ["POST"], "allow_writes": true,
            "body": true, "max_body_bytes": 16
        }));
        assert!(matches!(
            m.sample(&req(Method::POST, Some(10))),
            Sample::WithBody
        ));
        assert!(matches!(m.sample(&req(Method::POST, Some(17))), Sample::No));
    }

    #[test]
    fn the_share_is_respected() {
        let m = policy(serde_json::json!({"upstream": "b", "percent": 10}));
        let n = (0..1000)
            .filter(|_| !matches!(m.sample(&req(Method::GET, None)), Sample::No))
            .count();
        assert_eq!(n, 100);
    }
}
