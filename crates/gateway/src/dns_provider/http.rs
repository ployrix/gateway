//! The HTTP client of the DNS providers: one base URL, fixed (sensitive)
//! authentication headers, bounded answers and a deadline per call.

use http::{HeaderName, HeaderValue, Method};
use http_body_util::{BodyExt, Full, Limited};
use serde_json::Value;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(30);
const MAX_BODY: usize = 1 << 20;

type Connector = hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>;

pub(super) struct Http {
    /// e.g. `https://api.example.com/v2`, without the trailing slash.
    base: String,
    label: &'static str,
    auth: Vec<(HeaderName, HeaderValue)>,
    client: hyper_util::client::legacy::Client<Connector, Full<bytes::Bytes>>,
}

pub(super) struct Reply {
    pub status: u16,
    pub body: bytes::Bytes,
}

impl Reply {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// A sensitive header value.
pub(super) fn secret_header(
    name: &'static str,
    value: &str,
) -> Result<(HeaderName, HeaderValue), String> {
    let mut v = HeaderValue::try_from(value)
        .map_err(|_| "the DNS provider token is not a valid header".to_owned())?;
    v.set_sensitive(true);
    Ok((HeaderName::from_static(name), v))
}

impl Http {
    pub fn new(
        label: &'static str,
        base: &str,
        auth: Vec<(HeaderName, HeaderValue)>,
    ) -> Result<Self, String> {
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_provider_and_platform_verifier(crate::tls::provider())
            .map_err(|e| format!("DNS provider TLS: {e}"))?
            .https_or_http()
            .enable_http1()
            .build();
        Ok(Self {
            base: base.trim_end_matches('/').to_owned(),
            label,
            auth,
            client: hyper_util::client::legacy::Client::builder(
                hyper_util::rt::TokioExecutor::new(),
            )
            .build(connector),
        })
    }

    /// `host[:port]` of the base URL (signed by Route 53).
    pub fn authority(&self) -> &str {
        let rest = self
            .base
            .split_once("://")
            .map_or(self.base.as_str(), |(_, r)| r);
        rest.split('/').next().unwrap_or(rest)
    }

    /// The host as the request carries it: the authority without a
    /// scheme's default port (what a signature must cover).
    pub fn signed_host(&self) -> &str {
        let a = self.authority();
        let default = if self.base.starts_with("https://") {
            ":443"
        } else {
            ":80"
        };
        a.strip_suffix(default).unwrap_or(a)
    }

    /// The path of the base URL (`/v2`, or empty).
    pub fn base_path(&self) -> &str {
        let rest = self
            .base
            .split_once("://")
            .map_or(self.base.as_str(), |(_, r)| r);
        rest.find('/').map_or("", |i| &rest[i..])
    }

    /// One call; any status is returned, transport failures are errors.
    pub async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<(&'static str, Vec<u8>)>,
        extra: &[(HeaderName, HeaderValue)],
    ) -> Result<Reply, String> {
        let what = self.what(&method, path);
        let mut req = http::Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.base))
            .header(http::header::ACCEPT, "application/json");
        for (k, v) in self.auth.iter().chain(extra) {
            req = req.header(k, v.clone());
        }
        let payload = match body {
            Some((kind, bytes)) => {
                req = req.header(http::header::CONTENT_TYPE, kind);
                bytes
            }
            None => Vec::new(),
        };
        let req = req
            .body(Full::new(bytes::Bytes::from(payload)))
            .map_err(|e| format!("{what}: {e}"))?;
        let call = async {
            let resp = self
                .client
                .request(req)
                .await
                .map_err(|e| format!("{what}: {e}"))?;
            let status = resp.status().as_u16();
            let body = Limited::new(resp.into_body(), MAX_BODY)
                .collect()
                .await
                .map_err(|e| format!("{what}: {e}"))?
                .to_bytes();
            Ok(Reply { status, body })
        };
        tokio::time::timeout(TIMEOUT, call)
            .await
            .map_err(|_| format!("{what}: timed out"))?
    }

    /// A JSON call; any status is returned.
    pub async fn json(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        extra: &[(HeaderName, HeaderValue)],
    ) -> Result<Reply, String> {
        let body = body.map(|b| ("application/json", b.to_string().into_bytes()));
        self.send(method, path, body, extra).await
    }

    /// A JSON call that must succeed; its answer.
    pub async fn expect(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        extra: &[(HeaderName, HeaderValue)],
    ) -> Result<Value, String> {
        let what = self.what(&method, path);
        let r = self.json(method, path, body, extra).await?;
        if r.ok() {
            Ok(r.json())
        } else {
            Err(self.failed(&what, &r))
        }
    }

    pub fn what(&self, method: &Method, path: &str) -> String {
        format!(
            "{} {method} {}",
            self.label,
            path.split('?').next().unwrap_or("")
        )
    }

    /// An error naming the call, its status and the API's own messages.
    pub fn failed(&self, what: &str, r: &Reply) -> String {
        let mut msgs = Vec::new();
        let v = r.json();
        if v.is_null() {
            // Route 53 answers in XML.
            let text = String::from_utf8_lossy(&r.body);
            for tag in ["Code", "Message"] {
                if let Some(m) = super::route53::element(&text, tag).first() {
                    msgs.push(m.clone());
                }
            }
        } else {
            messages(&v, &mut msgs, 0);
        }
        let msgs: Vec<String> = msgs
            .into_iter()
            .take(3)
            .map(|m| m.chars().filter(|c| !c.is_control()).take(200).collect())
            .collect();
        format!("{what}: HTTP {} {}", r.status, msgs.join("; "))
            .trim_end()
            .to_owned()
    }
}

/// Messages from the usual error shapes: `message`, `error`, `errors`,
/// `detail`, `reason`, `description` (strings or nested).
fn messages(v: &Value, out: &mut Vec<String>, depth: u8) {
    if depth > 3 || out.len() >= 3 {
        return;
    }
    match v {
        Value::String(s) if depth > 0 => out.push(s.clone()),
        Value::Array(a) => a.iter().take(3).for_each(|x| messages(x, out, depth + 1)),
        Value::Object(o) => {
            for k in [
                "message",
                "error",
                "errors",
                "detail",
                "reason",
                "description",
            ] {
                if let Some(x) = o.get(k) {
                    messages(x, out, depth + 1);
                }
            }
        }
        _ => {}
    }
}
