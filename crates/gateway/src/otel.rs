//! OpenTelemetry traces (feature `otel`, ADR-G0007).
//!
//! One server span per request, a child of the client's W3C `traceparent`
//! when there is one; the request goes upstream with this span as its
//! parent. Spans are batched in a bounded queue (dropped, never waited for,
//! when the collector is slow) and sent as OTLP/HTTP protobuf through the
//! gateway's own hyper client on the tokio runtime.

use bytes::Bytes;
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use opentelemetry::propagation::TextMapPropagator;
use opentelemetry::trace::{
    Span as _, SpanKind, Status, TraceContextExt, Tracer as _, TracerProvider as _,
};
use opentelemetry::{Context, KeyValue};
use opentelemetry_http::{HeaderExtractor, HeaderInjector, HttpClient, HttpError};
use opentelemetry_otlp::{Protocol, WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{
    BatchConfigBuilder, BatchSpanProcessor, Sampler, SdkTracer, SdkTracerProvider,
};
use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::OnceLock;
use std::time::Duration;

/// Spans waiting for export; more are dropped.
const QUEUE: usize = 4_096;
/// Spans per export call.
const BATCH: usize = 512;
const EXPORT_TIMEOUT: Duration = Duration::from_secs(10);
/// A collector's answer is read up to this size.
const MAX_RESPONSE: usize = 64 * 1024;
const MAX_HEADERS: usize = 16;

static TRACER: OnceLock<SdkTracer> = OnceLock::new();

/// Export settings, from the command line.
#[derive(Clone)]
pub struct Settings {
    /// Full OTLP/HTTP traces URL, e.g. `http://collector:4318/v1/traces`.
    pub endpoint: String,
    pub service_name: String,
    /// Share of new traces recorded, 0.0 to 1.0; a client's sampled flag
    /// decides for traces it started.
    pub sample_ratio: f64,
    /// Extra request headers (collector credentials), from a file.
    pub headers: Vec<(String, String)>,
    pub node_id: Option<String>,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("endpoint", &shown(&self.endpoint))
            .field("service_name", &self.service_name)
            .field("sample_ratio", &self.sample_ratio)
            .field("headers", &self.headers.len())
            .finish_non_exhaustive()
    }
}

/// The endpoint without its query, which can be a key.
fn shown(endpoint: &str) -> std::borrow::Cow<'_, str> {
    ployrix_gateway_config::without_credentials(endpoint)
}

/// Checks an endpoint URL: `http` or `https`, a host, no credentials.
pub fn check_endpoint(url: &str) -> Result<(), String> {
    let uri: http::Uri = url.parse().map_err(|e| format!("endpoint: {e}"))?;
    match uri.scheme_str() {
        Some("http" | "https") => {}
        _ => return Err("endpoint: must start with http:// or https://".into()),
    }
    let Some(auth) = uri.authority() else {
        return Err("endpoint: no host".into());
    };
    if auth.as_str().contains('@') {
        return Err("endpoint: put credentials in --otlp-headers-file, not the URL".into());
    }
    Ok(())
}

/// Reads `Name: value` lines (blank lines and `#` comments skipped). The
/// values are credentials as a rule: read as a credential file
/// ([`crate::tls::read_credential_file`]).
pub fn read_headers(path: &Path) -> Result<Vec<(String, String)>, String> {
    let text = crate::tls::read_credential_file(path)
        .map_err(|e| format!("--otlp-headers-file {}: {e}", path.display()))?;
    parse_headers(&text)
}

fn parse_headers(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(format!("headers line {}: expected `Name: value`", n + 1));
        };
        let (name, value) = (name.trim(), value.trim());
        // Never echo the value: it is usually a credential.
        http::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| format!("headers line {}: bad header name", n + 1))?;
        http::HeaderValue::from_str(value)
            .map_err(|_| format!("headers line {}: bad header value", n + 1))?;
        out.push((name.to_owned(), value.to_owned()));
        if out.len() > MAX_HEADERS {
            return Err(format!("at most {MAX_HEADERS} headers"));
        }
    }
    Ok(out)
}

/// Flushes and stops the exporter when dropped, within two seconds: with all
/// that ends after the grace period it has to fit into what systemd waits.
#[derive(Debug)]
pub struct Guard(SdkTracerProvider);

impl Drop for Guard {
    fn drop(&mut self) {
        if let Err(e) = self.0.shutdown_with_timeout(Duration::from_secs(2)) {
            tracing::warn!(error = %e, "trace export did not flush");
        }
    }
}

/// Starts export; requests are traced from now on. Call once, inside the
/// tokio runtime.
pub fn install(s: Settings) -> Result<Guard, String> {
    check_endpoint(&s.endpoint)?;
    if !(0.0..=1.0).contains(&s.sample_ratio) {
        return Err("sample ratio must be between 0 and 1".into());
    }
    let client = OtlpClient::new()?;
    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_protocol(Protocol::HttpBinary)
        .with_endpoint(s.endpoint.clone())
        .with_timeout(EXPORT_TIMEOUT)
        .with_headers(s.headers.iter().cloned().collect::<HashMap<_, _>>())
        .with_http_client(client)
        .build()
        .map_err(|e| format!("OTLP exporter: {e}"))?;
    let processor = BatchSpanProcessor::builder(exporter)
        .with_batch_config(
            BatchConfigBuilder::default()
                .with_max_queue_size(QUEUE)
                .with_max_export_batch_size(BATCH)
                .build(),
        )
        .build();
    let mut resource = opentelemetry_sdk::Resource::builder_empty()
        .with_service_name(s.service_name.clone())
        .with_attribute(KeyValue::new("service.version", env!("CARGO_PKG_VERSION")));
    if let Some(id) = &s.node_id {
        resource = resource.with_attribute(KeyValue::new("service.instance.id", id.clone()));
    }
    let provider = SdkTracerProvider::builder()
        .with_span_processor(processor)
        .with_sampler(Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(
            s.sample_ratio,
        ))))
        .with_resource(resource.build())
        .build();
    TRACER
        .set(provider.tracer("ployrix-gateway"))
        .map_err(|_| "trace export is already set up".to_owned())?;
    tracing::info!(endpoint = %shown(&s.endpoint), ratio = s.sample_ratio, "trace export on");
    Ok(Guard(provider))
}

/// A request's span, ended by [`RequestSpan::finish`].
#[derive(Debug)]
pub struct RequestSpan {
    span: opentelemetry_sdk::trace::Span,
    method: http::Method,
}

/// Whether trace export is on: requests then get spans ([`start`]).
pub(crate) fn enabled() -> bool {
    TRACER.get().is_some()
}

/// Starts the span of a request and points its `traceparent` (and
/// `tracestate`) at it, so the upstream continues this trace. `None` when
/// export is off.
pub fn start(
    method: &http::Method,
    path: &str,
    host: Option<&str>,
    tls: bool,
    client: IpAddr,
    headers: &mut HeaderMap,
) -> Option<RequestSpan> {
    let tracer = TRACER.get()?;
    let propagator = TraceContextPropagator::new();
    let parent = propagator.extract(&HeaderExtractor(headers));
    let mut attrs = vec![
        KeyValue::new("http.request.method", method.as_str().to_owned()),
        KeyValue::new("url.path", path.to_owned()),
        KeyValue::new("url.scheme", if tls { "https" } else { "http" }),
        KeyValue::new("client.address", client.to_string()),
    ];
    if let Some(h) = host {
        attrs.push(KeyValue::new("server.address", h.to_owned()));
    }
    let span = tracer
        .span_builder(method.as_str().to_owned())
        .with_kind(SpanKind::Server)
        .with_attributes(attrs)
        .start_with_context(tracer, &parent);
    let cx = Context::new().with_remote_span_context(span.span_context().clone());
    headers.remove("tracestate");
    propagator.inject_context(&cx, &mut HeaderInjector(headers));
    Some(RequestSpan {
        span,
        method: method.clone(),
    })
}

impl RequestSpan {
    /// Ends the span when the response head is ready.
    pub fn finish(mut self, status: StatusCode, route: Option<&str>, upstream: Option<&str>) {
        self.span.set_attribute(KeyValue::new(
            "http.response.status_code",
            i64::from(status.as_u16()),
        ));
        if let Some(r) = route {
            self.span.update_name(format!("{} {r}", self.method));
            self.span
                .set_attribute(KeyValue::new("ployrix.route", r.to_owned()));
        }
        if let Some(u) = upstream {
            self.span
                .set_attribute(KeyValue::new("ployrix.upstream", u.to_owned()));
        }
        if status.is_server_error() {
            self.span
                .set_status(Status::error(status.as_str().to_owned()));
        }
        self.span.end();
    }
}

/// The exporter's HTTP client: the batch processor exports from its own
/// thread, so each call is run on the tokio runtime and awaited.
struct OtlpClient {
    rt: tokio::runtime::Handle,
    inner: hyper_util::client::legacy::Client<
        hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
        Full<Bytes>,
    >,
}

impl std::fmt::Debug for OtlpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OtlpClient")
    }
}

impl OtlpClient {
    fn new() -> Result<Self, String> {
        let rt = tokio::runtime::Handle::try_current()
            .map_err(|_| "trace export needs the tokio runtime".to_owned())?;
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .try_with_platform_verifier()
            .map_err(|e| format!("OTLP TLS: {e}"))?
            .https_or_http()
            .enable_http1()
            .build();
        let inner =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .pool_idle_timeout(Duration::from_secs(30))
                .pool_max_idle_per_host(2)
                .build(connector);
        Ok(Self { rt, inner })
    }
}

impl HttpClient for OtlpClient {
    fn send_bytes<'a, 'b>(
        &'a self,
        request: Request<Bytes>,
    ) -> Pin<Box<dyn Future<Output = Result<Response<Bytes>, HttpError>> + Send + 'b>>
    where
        'a: 'b,
        Self: 'b,
    {
        let inner = self.inner.clone();
        let task = self.rt.spawn(async move {
            let resp = tokio::time::timeout(EXPORT_TIMEOUT, inner.request(request.map(Full::new)))
                .await
                .map_err(|_| -> HttpError { "OTLP request timed out".into() })?
                .map_err(|e| -> HttpError { Box::new(e) })?;
            let (parts, body) = resp.into_parts();
            let body = Limited::new(body, MAX_RESPONSE)
                .collect()
                .await
                .map_err(|e| -> HttpError { e })?
                .to_bytes();
            Ok(Response::from_parts(parts, body))
        });
        Box::pin(async move { task.await.map_err(|e| -> HttpError { Box::new(e) })? })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_headers_file_is_read_as_a_credential_file() {
        let big = std::env::temp_dir().join(format!("pgw-otlp-headers-{}", std::process::id()));
        let mut text = b"Authorization: Bearer abc\n".to_vec();
        text.resize(2 * crate::tls::MAX_CREDENTIAL_FILE as usize, b'\n');
        std::fs::write(&big, text).expect("write");
        let err = read_headers(&big).expect_err("refused");
        assert!(err.contains("larger than 65536 bytes"), "{err}");
        let err = read_headers(&std::env::temp_dir()).expect_err("refused");
        assert!(err.contains("not a regular file"), "{err}");
        std::fs::write(&big, "Authorization: Bearer abc\n").expect("write");
        assert_eq!(
            read_headers(&big).expect("read"),
            vec![("Authorization".to_owned(), "Bearer abc".to_owned())]
        );
        let _ = std::fs::remove_file(big);
    }

    #[test]
    fn endpoints_and_header_files_are_checked() {
        assert!(check_endpoint("http://collector:4318/v1/traces").is_ok());
        assert!(check_endpoint("https://otlp.example/v1/traces").is_ok());
        let key = "https://otlp.example/v1/traces?key=secret";
        assert!(check_endpoint(key).is_ok());
        assert_eq!(shown(key), "https://otlp.example/v1/traces?…");
        for bad in [
            "collector:4318",
            "ftp://x/v1/traces",
            "https://u:p@x/v1/traces",
        ] {
            assert!(check_endpoint(bad).is_err(), "{bad}");
        }
        let h = parse_headers("# token\n\nAuthorization: Bearer abc\nX-Scope-OrgID: t1\n")
            .expect("headers");
        assert_eq!(
            h,
            vec![
                ("Authorization".into(), "Bearer abc".into()),
                ("X-Scope-OrgID".into(), "t1".into())
            ]
        );
        let err = parse_headers("Authorization Bearer secret-value").expect_err("no colon");
        assert!(!err.contains("secret-value"), "{err}");
        let err = parse_headers("Bad Name: secret-value").expect_err("bad name");
        assert!(!err.contains("secret-value"), "{err}");
        let many: String = (0..17).map(|i| format!("X-H{i}: v\n")).collect();
        assert!(parse_headers(&many).is_err());
    }
}
