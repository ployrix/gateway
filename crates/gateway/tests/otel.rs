//! Trace export: spans reach an OTLP/HTTP collector, and upstreams get the
//! gateway's span as their parent. One test: the tracer is process-wide.
#![cfg(feature = "otel")]

mod common;

use bytes::Bytes;
use common::*;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::any_value::Value;
use opentelemetry_proto::tonic::trace::v1::{
    Span, span::SpanKind, status::StatusCode as SpanStatus,
};
use ployrix_gateway::{Gateway, otel};
use prost::Message;
use serde_json::json;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

type Seen = Arc<Mutex<Vec<(http::HeaderMap, Bytes)>>>;

/// A server that records each request's headers and body and answers 200.
async fn recorder() -> (SocketAddr, Seen) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    let seen: Seen = Arc::default();
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let log = log.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let log = log.clone();
                    async move {
                        let (parts, body) = req.into_parts();
                        let body = body
                            .collect()
                            .await
                            .map(|b| b.to_bytes())
                            .unwrap_or_default();
                        log.lock().expect("log").push((parts.headers, body));
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    (addr, seen)
}

fn attr<'a>(s: &'a Span, key: &str) -> Option<&'a Value> {
    s.attributes
        .iter()
        .find(|a| a.key == key)?
        .value
        .as_ref()?
        .value
        .as_ref()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spans_are_exported_and_continue_the_clients_trace() {
    let (collector, exports) = recorder().await;
    let (backend, upstream_seen) = recorder().await;
    let dead = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr");

    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [
            {"id": "app", "tenant": "t", "targets": [{"address": backend.to_string()}]},
            {"id": "gone", "tenant": "t", "targets": [{"address": dead.to_string()}]}
        ],
        "routes": [
            {"id": "site", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
             "action": {"type": "forward", "upstream": "app"}},
            {"id": "broken", "tenant": "t", "listeners": ["web"], "hosts": ["b.test"],
             "action": {"type": "forward", "upstream": "gone"}}
        ]
    })))
    .await
    .expect("apply");
    let guard = otel::install(otel::Settings {
        endpoint: format!("http://{collector}/v1/traces"),
        service_name: "edge".into(),
        sample_ratio: 1.0,
        headers: vec![("Authorization".into(), "Bearer collector-token".into())],
        node_id: Some("node-1".into()),
    })
    .expect("install");
    let client = HttpClient::new(gw.listener_addr("web").await.expect("addr"));

    // 1. The client's sampled trace is continued.
    let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let (code, _, _) = client
        .send(
            "a.test",
            http::Method::GET,
            "/cart?x=1",
            Bytes::new(),
            &[("traceparent", parent), ("tracestate", "vendor=1")],
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    // 2. A new trace.
    let (code, _, _) = client.get("a.test", "/new").await;
    assert_eq!(code, StatusCode::OK);
    // 3. The client's unsampled trace stays unsampled (no span exported).
    let unsampled = "00-11111111111111111111111111111111-2222222222222222-00";
    let (code, _, _) = client
        .send(
            "a.test",
            http::Method::GET,
            "/quiet",
            Bytes::new(),
            &[("traceparent", unsampled)],
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    // 4. A failing upstream.
    let (failed_code, _, _) = client.get("b.test", "/").await;
    assert!(failed_code.is_server_error(), "{failed_code}");

    let seen = upstream_seen.lock().expect("seen").clone();
    assert_eq!(seen.len(), 3);
    let tp = |i: usize| seen[i].0["traceparent"].to_str().expect("ascii").to_owned();
    let first = tp(0);
    assert!(
        first.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"),
        "{first}"
    );
    assert!(first.ends_with("-01"));
    assert!(
        !first.contains("00f067aa0ba902b7"),
        "the gateway's span is the parent: {first}"
    );
    assert!(
        seen[0].0.get("tracestate").is_some_and(|v| v == "vendor=1"),
        "tracestate kept"
    );
    let second = tp(1);
    assert!(
        !second.contains("4bf92f3577b34da6a3ce929d0e0e4736") && second.ends_with("-01"),
        "{second}"
    );
    let third = tp(2);
    assert!(
        third.starts_with("00-11111111111111111111111111111111-") && third.ends_with("-00"),
        "{third}"
    );

    // Flushing waits for the exporter thread, which uses this runtime.
    tokio::task::spawn_blocking(move || drop(guard))
        .await
        .expect("flush");
    let exports = exports.lock().expect("exports").clone();
    assert!(!exports.is_empty(), "nothing exported");
    let mut spans = Vec::new();
    for (headers, body) in &exports {
        assert_eq!(headers["content-type"], "application/x-protobuf");
        assert_eq!(headers["authorization"], "Bearer collector-token");
        let req = ExportTraceServiceRequest::decode(body.as_ref()).expect("OTLP protobuf");
        for rs in req.resource_spans {
            let res = rs.resource.expect("resource");
            let get = |k: &str| {
                res.attributes
                    .iter()
                    .find(|a| a.key == k)
                    .and_then(|a| a.value.clone()?.value)
            };
            assert_eq!(get("service.name"), Some(Value::StringValue("edge".into())));
            assert_eq!(
                get("service.instance.id"),
                Some(Value::StringValue("node-1".into()))
            );
            spans.extend(rs.scope_spans.into_iter().flat_map(|s| s.spans));
        }
    }
    assert_eq!(
        spans.len(),
        3,
        "the unsampled request is not exported: {spans:#?}"
    );
    let continued = spans
        .iter()
        .find(|s| hex(&s.trace_id) == "4bf92f3577b34da6a3ce929d0e0e4736")
        .expect("continued span");
    assert_eq!(hex(&continued.parent_span_id), "00f067aa0ba902b7");
    assert_eq!(continued.kind, SpanKind::Server as i32);
    assert_eq!(continued.name, "GET site");
    assert!(
        first.contains(&hex(&continued.span_id)),
        "upstream parent is this span"
    );
    assert_eq!(
        attr(continued, "http.response.status_code"),
        Some(&Value::IntValue(200))
    );
    assert_eq!(
        attr(continued, "url.path"),
        Some(&Value::StringValue("/cart".into()))
    );
    assert_eq!(
        attr(continued, "server.address"),
        Some(&Value::StringValue("a.test".into()))
    );
    assert_eq!(
        attr(continued, "ployrix.upstream"),
        Some(&Value::StringValue("app".into()))
    );
    let failed = spans
        .iter()
        .find(|s| s.name == "GET broken")
        .expect("failed span");
    assert_eq!(
        attr(failed, "http.response.status_code"),
        Some(&Value::IntValue(i64::from(failed_code.as_u16())))
    );
    assert_eq!(
        failed.status.as_ref().map(|s| s.code),
        Some(SpanStatus::Error as i32)
    );
    assert!(
        continued
            .status
            .as_ref()
            .is_none_or(|s| s.code != SpanStatus::Error as i32)
    );
}
