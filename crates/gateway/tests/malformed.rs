//! Requests hyper cannot parse get the built-in error page instead of
//! hyper's empty automatic answer, and nothing else changes: an upstream's
//! own empty 400 passes through, keep-alive and HTTP/2 are untouched.

mod common;

use bytes::Bytes;
use common::*;
use http::{Request, Response};
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ployrix_gateway::Gateway;
use serde_json::json;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// An upstream whose every answer is 400 with an empty body and no other
/// header than hyper adds (`content-length: 0`, `date`).
async fn empty_400() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(400)
                            .body(Empty::<Bytes>::new())
                            .expect("resp"),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

async fn start(extra: serde_json::Value) -> (Arc<Gateway>, SocketAddr) {
    let up = empty_400().await;
    let mut d = json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "a", "targets": [{"address": up.to_string()}]}],
        "routes": [{"id": "r", "tenant": "a", "listeners": ["web"], "hosts": ["app.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    });
    if let serde_json::Value::Object(m) = extra {
        for (k, v) in m {
            d[k] = v;
        }
    }
    let gw = Gateway::new(None);
    gw.apply(config(d)).await.expect("apply");
    let a = gw.listener_addr("web").await.expect("addr");
    (gw, a)
}

/// One response read from a keep-alive connection: head and body.
async fn read_response(s: &mut TcpStream) -> (String, String) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), s.read(&mut chunk))
            .await
            .expect("read timed out")
            .expect("read");
        assert!(
            n > 0,
            "closed before a full head: {:?}",
            String::from_utf8_lossy(&buf)
        );
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let len = head
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length: ")
                .map(str::to_owned)
        })
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while buf.len() < end + len {
        let n = s.read(&mut chunk).await.expect("read");
        assert!(n > 0, "closed inside the body");
        buf.extend_from_slice(&chunk[..n]);
    }
    (
        head,
        String::from_utf8_lossy(&buf[end..end + len]).into_owned(),
    )
}

fn assert_page(head: &str, body: &str, status: &str) {
    assert!(
        head.starts_with(&format!("HTTP/1.1 {status}\r\n")),
        "{head}"
    );
    let lower = head.to_ascii_lowercase();
    assert!(
        lower.contains("content-type: text/html; charset=utf-8\r\n"),
        "{head}"
    );
    assert!(lower.contains("connection: close\r\n"), "{head}");
    assert!(lower.contains("cache-control: no-store\r\n"), "{head}");
    assert!(
        lower.contains("x-content-type-options: nosniff\r\n"),
        "{head}"
    );
    assert!(
        lower.contains("content-security-policy: default-src 'none'"),
        "{head}"
    );
    assert!(lower.contains("\r\ndate: "), "{head}");
    assert!(body.starts_with("<!doctype html>"), "{body}");
    assert!(body.contains("<dt>Request ID</dt><dd>"), "{body}");
    assert!(!body.contains("<dt>Host</dt>"), "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_invalid_header_name_gets_the_page() {
    let (_gw, a) = start(json!({})).await;
    let mut s = TcpStream::connect(a).await.expect("connect");
    s.write_all(b"GET / HTTP/1.1\r\nHost: app.test\r\nBad Header: x\r\n\r\n")
        .await
        .expect("write");
    let (head, body) = read_response(&mut s).await;
    assert_page(&head, &body, "400 Bad Request");
    assert!(body.contains("https://ployrix.com"));
    // The connection is closed after the answer.
    let mut rest = Vec::new();
    s.read_to_end(&mut rest).await.expect("eof");
    assert!(rest.is_empty());
}

/// A visitor's screenshot leads to the request in the log, also where
/// requests have a file of their own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_id_on_an_error_page_is_in_the_access_log_file() {
    let dir = TempDir::new("error-ids");
    let path = dir.path().join("access.log");
    let log = ployrix_gateway::access_log::AccessLog::open(&path).expect("open");
    let up = empty_400().await;
    let gw = Gateway::new(None);
    gw.set_access_log(log.clone());
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "a", "targets": [{"address": up.to_string()}]}],
        "routes": [{"id": "r", "tenant": "a", "listeners": ["web"], "hosts": ["app.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    })))
    .await
    .expect("apply");
    let a = gw.listener_addr("web").await.expect("addr");
    let ask = |raw: &'static str| async move {
        let mut s = TcpStream::connect(a).await.expect("connect");
        s.write_all(raw.as_bytes()).await.expect("send");
        read_response(&mut s).await
    };
    // Answered by the application: no page, no id.
    ask("GET /app HTTP/1.1\r\nHost: app.test\r\n\r\n").await;
    // No route.
    let (_, json) =
        ask("GET /lost HTTP/1.1\r\nHost: no.test\r\nAccept: application/json\r\n\r\n").await;
    let json: serde_json::Value = serde_json::from_str(&json).expect("JSON");
    // A header that cannot be read, and so nothing of the request.
    let (head, page) = ask("GET /x HTTP/1.1\r\nHost: app.test\r\nBad Header: x\r\n\r\n").await;
    assert_page(&head, &page, "400 Bad Request");
    let shown = page
        .split("<dt>Request ID</dt><dd>")
        .nth(1)
        .and_then(|rest| rest.split("</dd>").next())
        .expect("an id");

    assert!(log.wait_written(std::time::Duration::from_secs(10)));
    let text = std::fs::read_to_string(&path).expect("log");
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).expect("JSON line"))
        .collect();
    assert_eq!(lines.len(), 3, "{text}");
    assert_eq!(lines[0]["RequestPath"], "/app");
    assert!(lines[0].get("request_id").is_none(), "{text}");
    assert_eq!(lines[1]["RequestPath"], "/lost");
    assert_eq!(lines[1]["request_id"], json["request_id"], "{text}");
    let unread = &lines[2];
    assert_eq!(unread["request_id"], shown, "{text}");
    assert_eq!(unread["DownstreamStatus"], 400);
    assert_eq!(unread["DownstreamContentSize"], page.len());
    assert_eq!(unread["ClientHost"], "127.0.0.1");
    assert_eq!(unread["entryPointName"], "web");
    for (field, nothing) in [
        ("RequestMethod", "-"),
        ("RequestHost", ""),
        ("RequestPath", ""),
    ] {
        assert_eq!(unread[field], nothing, "{field}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_method_and_version_get_the_page() {
    let (_gw, a) = start(json!({})).await;
    let r = raw(
        a,
        b"G@T / HTTP/1.1\r\nHost: app.test\r\n\r\n",
        std::time::Duration::from_secs(5),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{r}");
    assert!(r.contains("<!doctype html>"), "{r}");
    let r = raw(
        a,
        b"GET / HTTP/9.9\r\nHost: app.test\r\n\r\n",
        std::time::Duration::from_secs(5),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{r}");
    assert!(r.contains("<!doctype html>"), "{r}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn too_many_headers_get_431_with_the_page() {
    let (_gw, a) = start(json!({})).await;
    let mut req = String::from("GET / HTTP/1.1\r\nHost: app.test\r\n");
    for i in 0..300 {
        req.push_str(&format!("x-h{i}: v\r\n"));
    }
    req.push_str("\r\n");
    let mut s = TcpStream::connect(a).await.expect("connect");
    s.write_all(req.as_bytes()).await.expect("write");
    let (head, body) = read_response(&mut s).await;
    assert_page(&head, &body, "431 Request Header Fields Too Large");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_uri_over_the_limit_gets_414_with_the_page() {
    let (_gw, a) = start(json!({})).await;
    let req = format!(
        "GET /{} HTTP/1.1\r\nHost: app.test\r\n\r\n",
        "a".repeat(70_000)
    );
    let mut s = TcpStream::connect(a).await.expect("connect");
    s.write_all(req.as_bytes()).await.expect("write");
    let (head, body) = read_response(&mut s).await;
    assert_page(&head, &body, "414 URI Too Long");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn branding_off_removes_the_logo_and_link() {
    let (_gw, a) = start(json!({"error_pages": {"branding": false}})).await;
    let mut s = TcpStream::connect(a).await.expect("connect");
    s.write_all(b"GET / HTTP/1.1\r\nHost: app.test\r\nBad Header: x\r\n\r\n")
        .await
        .expect("write");
    let (head, body) = read_response(&mut s).await;
    assert_page(&head, &body, "400 Bad Request");
    assert!(!body.contains("ployrix.com"));
    assert!(!body.contains("Ployrix"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upstreams_own_empty_400_passes_through_even_twice_on_one_connection() {
    let (_gw, a) = start(json!({})).await;
    let mut s = TcpStream::connect(a).await.expect("connect");
    for _ in 0..3 {
        s.write_all(b"GET / HTTP/1.1\r\nHost: app.test\r\n\r\n")
            .await
            .expect("write");
        let (head, body) = read_response(&mut s).await;
        assert!(head.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{head}");
        assert!(
            !head.to_ascii_lowercase().contains("content-type"),
            "{head}"
        );
        assert_eq!(body, "");
    }
    // The same connection then sends something unparseable: the page.
    s.write_all(b"GET / HTTP/1.1\r\nHost: app.test\r\nBad Header: x\r\n\r\n")
        .await
        .expect("write");
    let (head, body) = read_response(&mut s).await;
    assert_page(&head, &body, "400 Bad Request");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn normal_requests_and_keep_alive_are_unaffected() {
    let (_gw, a) = start(json!({})).await;
    let mut s = TcpStream::connect(a).await.expect("connect");
    for _ in 0..3 {
        s.write_all(b"GET / HTTP/1.1\r\nHost: nobody.test\r\nAccept: text/html\r\n\r\n")
            .await
            .expect("write");
        let (head, body) = read_response(&mut s).await;
        assert!(head.starts_with("HTTP/1.1 404 Not Found\r\n"), "{head}");
        assert!(
            !head.to_ascii_lowercase().contains("connection: close"),
            "{head}"
        );
        assert!(body.contains("No site is configured"), "{body}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http2_is_unaffected() {
    let (_gw, a) = start(json!({})).await;
    let tcp = TcpStream::connect(a).await.expect("connect");
    let (mut send, conn) = hyper::client::conn::http2::handshake::<_, _, Empty<Bytes>>(
        TokioExecutor::new(),
        TokioIo::new(tcp),
    )
    .await
    .expect("h2 handshake");
    tokio::spawn(conn);
    // An upstream 400 with an empty body, and a gateway 404.
    for (host, code) in [("app.test", 400u16), ("nobody.test", 404)] {
        let req = Request::get(format!("http://{host}/"))
            .body(Empty::new())
            .expect("request");
        let resp = send.send_request(req).await.expect("response");
        assert_eq!(resp.status().as_u16(), code);
        let body = resp.into_body().collect().await.expect("body").to_bytes();
        assert_eq!(body.is_empty(), code == 400);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upstream_400_that_closes_the_connection_is_not_replaced() {
    // `Connection: close` makes the answer byte-identical to hyper's
    // automatic one; the service counted it, so it passes through.
    let (_gw, a) = start(json!({})).await;
    for _ in 0..2 {
        let r = raw(
            a,
            b"GET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
            std::time::Duration::from_secs(5),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{r}");
        assert!(r.to_ascii_lowercase().contains("connection: close"), "{r}");
        assert!(r.ends_with("\r\n\r\n"), "{r}");
        assert!(!r.contains("<!doctype"), "{r}");
    }
}

/// Threat T7 on the paths that build a header from the request: nothing
/// sent in the host, path or query becomes a header or a second response.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redirects_cannot_be_split() {
    let (_gw, a) = start(json!({"routes": [
        {"id": "s", "tenant": "a", "listeners": ["web"], "hosts": ["*.app.test", "app.test"],
         "action": {"type": "redirect_https"}},
        {"id": "l", "tenant": "a", "listeners": ["web"], "hosts": ["moved.test"],
         "action": {"type": "redirect", "to": "https://new.test/", "status": 302, "keep_query": true}}
    ]}))
    .await;
    let evil = [
        "%0d%0aSet-Cookie:%20evil=1",
        "\rSet-Cookie: evil=1",
        "\nSet-Cookie: evil=1",
        "%0d%0a%0d%0aHTTP/1.1 200 OK",
        "\u{560a}\u{560d}Set-Cookie:evil=1",
        "\0",
        "\t",
    ];
    for e in evil {
        for (host, target) in [
            ("app.test".to_owned(), format!("/{e}")),
            ("app.test".to_owned(), format!("/?q={e}")),
            ("moved.test".to_owned(), format!("/?q={e}")),
            (format!("{e}.app.test"), "/".to_owned()),
            (format!("app.test{e}"), "/".to_owned()),
        ] {
            let mut s = TcpStream::connect(a).await.expect("connect");
            let req = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
            s.write_all(req.as_bytes()).await.expect("write");
            let mut out = Vec::new();
            // A refused request may end in a reset after the answer.
            let _ =
                tokio::time::timeout(std::time::Duration::from_secs(10), s.read_to_end(&mut out))
                    .await
                    .expect("answered");
            let out = String::from_utf8_lossy(&out);
            let head = out.split("\r\n\r\n").next().unwrap_or_default();
            assert!(head.starts_with("HTTP/1.1 "), "{req:?}: {out:?}");
            assert_eq!(
                out.matches("HTTP/1.1 ").count() - head[9..].matches("HTTP/1.1 ").count(),
                1,
                "one response: {req:?}: {out:?}"
            );
            for line in head.split(['\r', '\n']) {
                let name = line.split(':').next().unwrap_or_default();
                assert!(!name.eq_ignore_ascii_case("set-cookie"), "{req:?}: {out:?}");
            }
            if let Some(l) = head
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("location:"))
            {
                let to = l[9..].trim();
                assert!(
                    to.starts_with("https://app.test/") || to.starts_with("https://new.test/"),
                    "{req:?}: {l}"
                );
            }
        }
    }
}
