//! Forward auth ([`ployrix_gateway_config::ForwardAuth`], ADR G0014): an
//! external sign-in service is asked about every request of a route. Only
//! its 2xx answer lets the request on; a redirect or a 4xx is the
//! visitor's answer, and whatever else happens refuses the request.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use http::header::{self, HeaderName, HeaderValue};
use http::uri::PathAndQuery;
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri};
use http_body_util::BodyExt;
use prometheus_client::metrics::counter::Counter;
use tokio::sync::Semaphore;

use crate::balancer::{Sent, Tried};
use crate::client::Body;
use crate::metrics::{Metrics, UpstreamError};
use crate::proxy::{ConnInfo, Origin, status, up_error};
use crate::seldom::Seldom;
use crate::snapshot::UpstreamRt;

/// Marks a question, so that a service whose address leads back to a
/// guarded route is refused instead of asked without end.
const MARKER: HeaderName = HeaderName::from_static("x-ployrix-forward-auth");

/// The most of a visitor's answer (a login page, an error) passed on.
const MAX_ANSWER_BYTES: usize = 1 << 20;
/// The most of a 2xx answer read so its connection can be used again.
const MAX_DRAIN_BYTES: usize = 64 << 10;

const X_FORWARDED_METHOD: HeaderName = HeaderName::from_static("x-forwarded-method");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const X_FORWARDED_URI: HeaderName = HeaderName::from_static("x-forwarded-uri");
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
const X_ORIGINAL_METHOD: HeaderName = HeaderName::from_static("x-original-method");
const X_ORIGINAL_URL: HeaderName = HeaderName::from_static("x-original-url");

#[derive(Debug)]
struct Counters {
    allowed: Counter,
    refused: Counter,
    failed: Counter,
    timeout: Counter,
    busy: Counter,
}

/// A route's compiled `forward_auth`.
#[derive(Debug)]
pub struct ForwardAuth {
    /// The service. `None` (it is not in the document): every request is
    /// refused.
    service: Option<Arc<UpstreamRt>>,
    path: PathAndQuery,
    /// Headers only the service's answer may set on the request.
    identity: Box<[HeaderName]>,
    timeout: Duration,
    slots: Semaphore,
    metrics: Arc<Metrics>,
    counters: Counters,
    /// What the log hears of the service.
    told: Seldom,
    /// A visitor can bring this one about.
    told_loop: Seldom,
}

/// Why a request got no answer from the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// No target, or none could be reached.
    Unavailable,
    /// It answered, but not usably.
    Broken,
    Timeout,
}

/// The name as a folding application reads it, `_` and `.` as `-`.
fn folded(name: &HeaderName) -> std::borrow::Cow<'_, str> {
    let n = name.as_str();
    if !crate::proxy::folds(n) {
        return n.into();
    }
    n.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .into()
}

/// Headers some applications take for the URL or the method of a request
/// instead of the real ones.
fn names_other_request(folded: &str) -> bool {
    folded.starts_with("x-original-")
        || folded.starts_with("x-rewrite-")
        || matches!(
            folded,
            "x-forwarded-uri"
                | "x-forwarded-method"
                | "x-forwarded-path"
                | "x-http-method"
                | "x-http-method-override"
                | "x-method-override"
        )
}

/// The service allowed the request as it was routed: nothing in it may tell
/// the application of another URL or method.
fn strip_other_request(h: &mut HeaderMap) {
    let named: Vec<HeaderName> = h
        .keys()
        .filter(|n| names_other_request(&folded(n)))
        .cloned()
        .collect();
    for n in named {
        h.remove(n);
    }
}

impl ForwardAuth {
    pub fn new(
        c: &ployrix_gateway_config::ForwardAuth,
        service: Option<Arc<UpstreamRt>>,
        route: &str,
        metrics: &Arc<Metrics>,
    ) -> Result<Self, String> {
        let counter = |outcome| metrics.forward_auth_counter(route, outcome);
        Ok(Self {
            service,
            path: PathAndQuery::try_from(c.path.as_str()).map_err(|e| e.to_string())?,
            identity: c
                .response_headers
                .iter()
                .map(|h| HeaderName::try_from(h.as_str()).map_err(|e| e.to_string()))
                .collect::<Result<_, _>>()?,
            timeout: Duration::from_millis(c.timeout_ms),
            slots: Semaphore::new(c.max_in_flight.max(1) as usize),
            metrics: metrics.clone(),
            counters: Counters {
                allowed: counter("allowed"),
                refused: counter("refused"),
                failed: counter("failed"),
                timeout: counter("timeout"),
                busy: counter("busy"),
            },
            told: Seldom::default(),
            told_loop: Seldom::default(),
        })
    }

    /// Asks about `req`, which was routed by `host`. `None`: it goes on,
    /// with the identity headers of the answer. Otherwise the visitor's
    /// answer.
    pub(crate) async fn check<B>(
        &self,
        req: &mut Request<B>,
        conn: &ConnInfo,
        origin: Origin,
        host: &str,
    ) -> Option<Response<Body>> {
        if req.headers().contains_key(&MARKER) {
            self.counters.failed.inc();
            self.told_loop.say(|not_logged| {
                tracing::warn!(
                    not_logged,
                    "a forward_auth question came back to a guarded route: the service's address leads to this gateway"
                );
            });
            return Some(status(StatusCode::LOOP_DETECTED));
        }
        let question = self.question(req, conn, origin, host);
        // Whatever happens next, the client's own copies are gone.
        for name in &self.identity {
            crate::proxy::strip_header(req.headers_mut(), name);
        }
        let Some(question) = question else {
            return Some(status(StatusCode::BAD_REQUEST));
        };
        let Ok(_slot) = self.slots.try_acquire() else {
            self.counters.busy.inc();
            return Some(crate::overload::refused(
                &self.metrics,
                "forward_auth",
                Duration::from_secs(1),
            ));
        };
        let answer = match self.ask(origin, question).await {
            Ok(a) => a,
            Err(why) => {
                let code = match why {
                    Failure::Timeout => {
                        self.counters.timeout.inc();
                        return Some(status(StatusCode::GATEWAY_TIMEOUT));
                    }
                    Failure::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
                    Failure::Broken => StatusCode::BAD_GATEWAY,
                };
                self.counters.failed.inc();
                return Some(status(code));
            }
        };
        if answer.status().is_success() {
            self.counters.allowed.inc();
            let given = answer.headers();
            let h = req.headers_mut();
            strip_other_request(h);
            for name in &self.identity {
                for v in given.get_all(name) {
                    h.append(name.clone(), v.clone());
                }
            }
            crate::proxy::keep_from_connection(h, &self.identity);
            return None;
        }
        self.counters.refused.inc();
        let (mut parts, body) = answer.into_parts();
        crate::proxy::strip_hop_by_hop(&mut parts.headers);
        crate::proxy::strip_cache_control(&mut parts.headers);
        parts.headers.remove(header::CONTENT_LENGTH);
        // The answer is this visitor's: no cache on the way may keep it.
        parts
            .headers
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        let mut resp = Response::new(crate::client::full(body));
        *resp.status_mut() = parts.status;
        *resp.headers_mut() = parts.headers;
        Some(crate::proxy::without_forbidden_body(resp, req.method()))
    }

    /// The headers of the question about `req`; `None` when the request
    /// cannot be described in headers.
    fn question<B>(
        &self,
        req: &Request<B>,
        conn: &ConnInfo,
        origin: Origin,
        host: &str,
    ) -> Option<HeaderMap> {
        let incoming = req.headers();
        let mut h = HeaderMap::with_capacity(incoming.len() + 10);
        for (name, value) in incoming {
            if !self.withheld(name) {
                h.append(name.clone(), value.clone());
            }
        }
        // `Connection` was kept until here: it may name others.
        crate::proxy::strip_hop_by_hop(&mut h);
        let https = crate::proxy::forwarded_https(origin.trusted, incoming, conn.tls);
        let scheme = if https { "https" } else { "http" };
        let authority = public_authority(host, asked_port(req), https);
        let pq = req.uri().path_and_query().map_or("/", PathAndQuery::as_str);
        let method = HeaderValue::from_str(req.method().as_str()).ok()?;
        let ip = HeaderValue::try_from(origin.ip.to_canonical().to_string()).ok()?;
        let url = format!("{scheme}://{authority}{pq}");
        h.insert(X_FORWARDED_METHOD, method.clone());
        h.insert(X_ORIGINAL_METHOD, method);
        h.insert(X_FORWARDED_PROTO, HeaderValue::from_static(scheme));
        h.insert(X_FORWARDED_HOST, HeaderValue::try_from(authority).ok()?);
        h.insert(
            X_FORWARDED_URI,
            HeaderValue::from_bytes(pq.as_bytes()).ok()?,
        );
        h.insert(
            X_ORIGINAL_URL,
            HeaderValue::from_bytes(url.as_bytes()).ok()?,
        );
        h.insert(X_FORWARDED_FOR, ip.clone());
        h.insert(X_REAL_IP, ip);
        h.insert(MARKER, HeaderValue::from_static("1"));
        Some(h)
    }

    /// Whether the client's header stays out of the question: it is not
    /// about a `GET` without a body, or the service could take it for the
    /// gateway's word. Read as an application reads it, `_` as `-`.
    fn withheld(&self, name: &HeaderName) -> bool {
        let n = &*folded(name);
        // The client's own credentials are what the service judges, even
        // when its answer replaces them.
        if *name == header::AUTHORIZATION {
            return false;
        }
        [
            "x-forwarded-",
            "x-original-",
            "x-rewrite-",
            "x-auth-request-",
            "x-ployrix-",
            "content-",
            "if-",
        ]
        .iter()
        .any(|p| n.starts_with(p))
            || names_other_request(n)
            || matches!(
                n,
                "host"
                    | "range"
                    | "expect"
                    | "forwarded"
                    | "x-real-ip"
                    | "x-client-ip"
                    | "x-cluster-client-ip"
                    | "true-client-ip"
                    | "cf-connecting-ip"
            )
            || self
                .identity
                .iter()
                .any(|i| crate::proxy::fold_eq(i.as_str(), n))
    }

    /// The service's answer, read whole, when it is one that decides: 2xx,
    /// 3xx (but 304) or 4xx.
    async fn ask(&self, origin: Origin, headers: HeaderMap) -> Result<Response<Bytes>, Failure> {
        let up = self.service.as_ref().ok_or(Failure::Unavailable)?;
        let deadline = tokio::time::Instant::now() + self.timeout;
        let _place = match &up.gate {
            None => None,
            Some(g) => Some(
                tokio::time::timeout_at(deadline, g.enter())
                    .await
                    .map_err(|_| Failure::Timeout)?
                    .map_err(|_| Failure::Unavailable)?,
            ),
        };
        let mut tried = Tried::default();
        let mut lost = false;
        // Another target when one cannot be reached.
        let began = Instant::now();
        for tries in 0..Tried::MOST {
            if !crate::proxy::one_more(tries, began) {
                break;
            }
            let Some(mut attempt) = up.balancer.pick(origin.ip, &tried) else {
                up_error(up, UpstreamError::NoHealthyTarget);
                return Err(Failure::Unavailable);
            };
            let addr = attempt.address.clone();
            let authority = attempt.authority(&up.balancer);
            let req = self
                .request(up, authority, headers.clone())
                .ok_or(Failure::Broken)?;
            let sent = up
                .client
                .request_upstream_at(&addr, req, Instant::now(), &mut lost);
            match tokio::time::timeout_at(deadline, sent).await {
                Err(_) => {
                    attempt.report(false);
                    attempt.count(StatusCode::GATEWAY_TIMEOUT);
                    up_error(up, UpstreamError::Timeout);
                    self.told.say(|not_logged| {
                        tracing::warn!(upstream = %up.id, target = %addr, not_logged, "the forward_auth service did not answer in time");
                    });
                    return Err(Failure::Timeout);
                }
                Ok(Err(e)) => {
                    let connect = e.is_connect();
                    attempt.report(false);
                    attempt.count(StatusCode::BAD_GATEWAY);
                    up_error(
                        up,
                        if connect {
                            UpstreamError::Connect
                        } else {
                            UpstreamError::Protocol
                        },
                    );
                    self.told.say(|not_logged| {
                        tracing::warn!(upstream = %up.id, target = %addr, error = %e, not_logged, "the forward_auth service could not be asked");
                    });
                    if !connect {
                        return Err(Failure::Broken);
                    }
                    tried.push(&attempt);
                }
                Ok(Ok(resp)) => {
                    attempt.answered(resp.status(), Sent::NoBody);
                    attempt.report(true);
                    let code = resp.status();
                    let decides = code.is_success()
                        || code.is_client_error()
                        || (code.is_redirection() && code != StatusCode::NOT_MODIFIED);
                    if !decides {
                        self.told.say(|not_logged| {
                            tracing::warn!(upstream = %up.id, target = %addr, status = code.as_u16(), not_logged, "the forward_auth service answered with a status that decides nothing");
                        });
                        return Err(Failure::Broken);
                    }
                    let (parts, body) = resp.into_parts();
                    if code.is_success() {
                        // Read only so the connection can be used again:
                        // the status has decided.
                        let _ = tokio::time::timeout_at(
                            deadline.min(tokio::time::Instant::now() + Duration::from_millis(100)),
                            read(body, MAX_DRAIN_BYTES),
                        )
                        .await;
                        return Ok(Response::from_parts(parts, Bytes::new()));
                    }
                    return match tokio::time::timeout_at(deadline, read(body, MAX_ANSWER_BYTES))
                        .await
                    {
                        Ok(Some(b)) => Ok(Response::from_parts(parts, b)),
                        Ok(None) => Err(Failure::Broken),
                        Err(_) => Err(Failure::Timeout),
                    };
                }
            }
        }
        Err(Failure::Unavailable)
    }

    fn request(
        &self,
        up: &UpstreamRt,
        authority: Option<http::uri::Authority>,
        mut headers: HeaderMap,
    ) -> Option<Request<Body>> {
        let mut req = Request::new(crate::client::empty());
        *req.method_mut() = Method::GET;
        if up.h2 {
            let mut parts = http::uri::Parts::default();
            parts.scheme = Some(http::uri::Scheme::HTTP);
            parts.authority = Some(authority?);
            parts.path_and_query = Some(self.path.clone());
            *req.uri_mut() = Uri::from_parts(parts).ok()?;
            *req.version_mut() = http::Version::HTTP_2;
        } else {
            // The service's own address: what it is asked about is in the
            // `X-Forwarded-*` headers.
            let host = match &authority {
                Some(a) => HeaderValue::from_str(a.as_str()).ok()?,
                None => HeaderValue::from_static("localhost"),
            };
            headers.insert(header::HOST, host);
            *req.uri_mut() = crate::proxy::origin_form(&self.path);
        }
        *req.headers_mut() = headers;
        Some(req)
    }
}

/// `body` whole; `None` when it breaks or is longer than `max`.
async fn read<B>(mut body: B, max: usize) -> Option<Bytes>
where
    B: http_body::Body<Data = Bytes> + Unpin,
{
    let mut out = BytesMut::new();
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame.ok()?.into_data() {
            if out.len() + data.len() > max {
                return None;
            }
            out.extend_from_slice(&data);
        }
    }
    Some(out.freeze())
}

/// The port the request names after its host.
fn asked_port<B>(req: &Request<B>) -> Option<u16> {
    let raw = match req.uri().authority() {
        Some(a) => a.as_str(),
        None => req.headers().get(header::HOST)?.to_str().ok()?,
    };
    let (_, port) = raw.trim().rsplit_once(':')?;
    // The last group of an IPv6 address without a port ends in `]`.
    port.parse().ok()
}

/// The routed host as the visitor's browser writes it: no port when it is
/// the scheme's own.
fn public_authority(host: &str, port: Option<u16>, https: bool) -> String {
    let bare_v6 = host.contains(':') && !host.starts_with('[');
    let host = if bare_v6 {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    match port {
        Some(p) if p != if https { 443 } else { 80 } => format!("{host}:{p}"),
        _ => host,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_host_is_written_as_a_browser_does() {
        assert_eq!(public_authority("a.test", Some(443), true), "a.test");
        assert_eq!(public_authority("a.test", Some(443), false), "a.test:443");
        assert_eq!(public_authority("a.test", Some(8443), true), "a.test:8443");
        assert_eq!(public_authority("::1", Some(80), false), "[::1]");
        assert_eq!(public_authority("[::1]", None, false), "[::1]");
    }

    #[test]
    fn the_port_is_read_from_the_host() {
        let port = |h: &str| asked_port(&Request::builder().header("host", h).body(()).expect("r"));
        assert_eq!(port("a.test:8080"), Some(8080));
        assert_eq!(port("a.test"), None);
        assert_eq!(port("[::1]"), None);
        assert_eq!(port("[::1]:81"), Some(81));
    }
}
