//! The hosting engine: static files.
#![cfg(feature = "hosting")]

mod common;

use bytes::Bytes;
use common::*;
use http::{Method, StatusCode};
use ployrix_gateway::Gateway;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// A fresh directory under the system temp dir, removed on drop.
struct Dir(PathBuf);
impl Dir {
    fn new(tag: &str) -> Self {
        // The clock alone is not unique: parallel tests share a tag, and
        // some clocks tick in microseconds.
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "pgw-{tag}-{}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&p).expect("mkdir");
        Self(p.canonicalize().expect("canonical"))
    }
    fn put(&self, rel: &str, body: &[u8]) {
        let p = self.0.join(rel);
        std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        std::fs::write(p, body).expect("write");
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn site(root: &Path, extra: serde_json::Value) -> serde_json::Value {
    let mut action = json!({"type": "static", "root": root});
    for (k, v) in extra.as_object().expect("object") {
        action[k] = v.clone();
    }
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "routes": [{"id": "s", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": action,
                    "middlewares": {"response_headers": {"X-Site": "s"}}}]
    })
}

async fn start(cfg: serde_json::Value) -> (Arc<Gateway>, HttpClient) {
    let gw = Gateway::new(None);
    gw.apply(config(cfg)).await.expect("valid configuration");
    let addr = gw.listener_addr("web").await.expect("web listener");
    (gw, HttpClient::new(addr))
}

/// A root swapped for a symbolic link (by whoever can write its parent)
/// is not followed: the link's target is never served.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_root_replaced_by_a_link_is_not_followed() {
    let d = Dir::new("rootswap");
    d.put("site/index.html", b"ok");
    d.put("other/secret.txt", b"SECRET");
    let root = d.0.join("site");
    let (_gw, c) = start(site(&root, json!({}))).await;
    assert_eq!(c.get("h.test", "/").await.1, "ok");
    std::fs::rename(&root, d.0.join("site.old")).expect("rename");
    std::os::unix::fs::symlink(d.0.join("other"), &root).expect("symlink");
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    let (code, body, _) = c.get("h.test", "/secret.txt").await;
    assert!(!body.contains("SECRET"), "{code}: {body}");
    assert!(code.is_client_error() || code.is_server_error(), "{code}");
    // Put back as a directory, it serves again.
    std::fs::remove_file(&root).expect("unlink");
    std::fs::rename(d.0.join("site.old"), &root).expect("rename back");
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert_eq!(c.get("h.test", "/").await.1, "ok");
}

/// A FIFO under the root (a site's own code can make one) is not a file:
/// 404 at once, and the worker that looked is not held.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fifo_under_the_root_is_not_served() {
    let d = Dir::new("fifo");
    d.put("index.html", b"ok");
    let fifo = d.0.join("pipe.html");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo");
    assert!(made.success());
    let (_gw, c) = start(site(&d.0, json!({}))).await;
    for _ in 0..4 {
        let r = tokio::time::timeout(Duration::from_secs(5), c.get("h.test", "/pipe.html")).await;
        assert_eq!(r.expect("answered").0, StatusCode::NOT_FOUND);
    }
    assert_eq!(c.get("h.test", "/").await.1, "ok");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serves_files_index_and_media_types() {
    let d = Dir::new("files");
    d.put("index.html", b"<h1>home</h1>");
    d.put("css/app.css", b"body{}");
    d.put("docs/index.html", b"docs");
    d.put("a b.txt", b"spaced");
    let (_gw, c) = start(site(&d.0, json!({"cache_control": "public, max-age=60"}))).await;

    let (code, body, h) = c.send("h.test", Method::GET, "/", Bytes::new(), &[]).await;
    assert_eq!((code, body.as_str()), (StatusCode::OK, "<h1>home</h1>"));
    assert_eq!(h["content-type"], "text/html; charset=utf-8");
    assert_eq!(h["cache-control"], "public, max-age=60");
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["x-site"], "s", "route response headers apply");
    assert_eq!(h["content-length"], "13");

    let (_, body, h) = c.get("h.test", "/css/app.css").await;
    assert_eq!(
        (body.as_str(), h["content-type"].to_str().ok()),
        ("body{}", Some("text/css; charset=utf-8"))
    );
    assert_eq!(c.get("h.test", "/a%20b.txt").await.1, "spaced");
    assert_eq!(c.get("h.test", "/docs/").await.1, "docs");

    let (code, _, h) = c
        .send("h.test", Method::GET, "/docs?x=1", Bytes::new(), &[])
        .await;
    assert_eq!(code, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(h["location"], "/docs/?x=1");

    let (code, body, h) = c.send("h.test", Method::HEAD, "/", Bytes::new(), &[]).await;
    assert_eq!((code, body.as_str()), (StatusCode::OK, ""));
    assert_eq!(h["content-length"], "13");
    let (code, _, h) = c.send("h.test", Method::POST, "/", Bytes::new(), &[]).await;
    assert_eq!(code, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(h["allow"], "GET, HEAD");
    assert_eq!(c.get("h.test", "/missing").await.0, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_outside_the_root_or_hidden_is_reachable() {
    let outside = Dir::new("outside");
    outside.put("secret.txt", b"SECRET");
    let d = Dir::new("root");
    d.put("ok.txt", b"ok");
    d.put(".env", b"SECRET");
    d.put(".git/config", b"SECRET");
    d.put(".well-known/security.txt", b"contact");
    std::os::unix::fs::symlink(outside.0.join("secret.txt"), d.0.join("link.txt"))
        .expect("symlink");
    std::os::unix::fs::symlink(&outside.0, d.0.join("linkdir")).expect("symlink");
    std::os::unix::fs::symlink("/etc", d.0.join("etc")).expect("symlink");
    let (gw, c) = start(site(&d.0, json!({}))).await;
    let addr = gw.listener_addr("web").await.expect("addr");

    assert_eq!(c.get("h.test", "/ok.txt").await.1, "ok");
    assert_eq!(
        c.get("h.test", "/.well-known/security.txt").await.1,
        "contact"
    );
    for p in [
        "/link.txt",
        "/linkdir/secret.txt",
        "/etc/passwd",
        "/.env",
        "/.git/config",
        "/%2e%2e/secret.txt",
        "/x/%2E%2E/%2e%2e/secret.txt",
        "/..%2fsecret.txt",
        "/%2e%2e%2f%2e%2e%2fetc/passwd",
        "/%00",
        "/ok.txt%00.html",
    ] {
        let (code, body, _) = c.send("h.test", Method::GET, p, Bytes::new(), &[]).await;
        assert!(
            code == StatusCode::NOT_FOUND || code == StatusCode::BAD_REQUEST,
            "{p}: {code}"
        );
        assert!(
            !body.contains("SECRET") && !body.contains("root:"),
            "{p}: {body}"
        );
    }
    // Raw dot segments never reach a file either.
    for req in [
        &b"GET /../secret.txt HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n"[..],
        b"GET /linkdir/../../etc/passwd HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n",
    ] {
        let out = raw(addr, req, Duration::from_secs(2)).await;
        assert!(!out.contains("SECRET") && !out.contains("root:"), "{out}");
        assert!(!out.starts_with("HTTP/1.1 200"), "{out}");
    }
}

/// Server-side sources, keys, databases, backups and secret files are
/// never sent from a plain static site, whatever the request's spelling,
/// the site's index or fallback, or a link that names them.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sources_keys_databases_and_backups_are_never_sent() {
    let d = Dir::new("sensitive");
    d.put("index.html", b"app");
    for f in [
        "config.php",
        "old.php3",
        "x.PHP5",
        "y.php7",
        "z.php8",
        "t.phtml",
        "a.phar",
        "db.inc",
        "wp-config.php.bak",
        "server.key",
        "tls/site.pem",
        "store.p12",
        "app.sqlite",
        "data.db",
        "dump.sql",
        "dump.sql.gz",
        "index.html.bak",
        "index.html~",
        "debug.log",
        "production.env",
        "web.config",
        "secrets.yml",
        "id_rsa",
        ".env",
        ".git/config",
        "uploads/shell.php",
    ] {
        d.put(f, b"SECRET");
    }
    d.put("ca.crt", b"public");
    std::os::unix::fs::symlink("config.php", d.0.join("logo.png")).expect("symlink");
    std::os::unix::fs::symlink("logo.png", d.0.join("chain.png")).expect("symlink");
    std::os::unix::fs::symlink(".git", d.0.join("site")).expect("symlink");
    std::os::unix::fs::symlink("index.html", d.0.join("home.html")).expect("symlink");
    // Links in the middle of a path: to a hidden folder, and a harmless one.
    std::os::unix::fs::symlink("./tls/../.git", d.0.join("deep")).expect("symlink");
    d.put("assets/app.js", b"js");
    std::os::unix::fs::symlink("assets", d.0.join("static")).expect("symlink");
    for (extra, fallback) in [
        (json!({}), false),
        (json!({"fallback": "/index.html"}), true),
    ] {
        let (_gw, c) = start(site(&d.0, extra)).await;
        assert_eq!(c.get("h.test", "/ca.crt").await.1, "public");
        assert_eq!(
            c.get("h.test", "/home.html").await.1,
            "app",
            "a harmless link"
        );
        assert_eq!(
            c.get("h.test", "/static/app.js").await.1,
            "js",
            "a harmless folder link"
        );
        for p in [
            "/config.php",
            "/CONFIG.PHP",
            "/config%2Ephp",
            "/config%2ePHP",
            "/old.php3",
            "/x.php5",
            "/x.PHP5",
            "/y.php7",
            "/z.php8",
            "/t.phtml",
            "/a.phar",
            "/db.inc",
            "/wp-config.php.bak",
            "/server.key",
            "/tls/site.pem",
            "/store.p12",
            "/app.sqlite",
            "/data.db",
            "/dump.sql",
            "/dump.sql.gz",
            "/index.html.bak",
            "/index.html~",
            "/index.html%7E",
            "/debug.log",
            "/production.env",
            "/web.config",
            "/secrets.yml",
            "/id_rsa",
            "/.env",
            "/%2Eenv",
            "/.git/config",
            "/uploads/shell.php",
            "/uploads//shell.php",
            "/logo.png",
            "/chain.png",
            "/site/",
            "/site/config",
            "/deep/config",
            "/static/../site/config",
        ] {
            let (code, body, _) = c.send("h.test", Method::GET, p, Bytes::new(), &[]).await;
            assert!(!body.contains("SECRET"), "{p}: {body}");
            // 400: the gateway refuses some encodings before any lookup.
            // On a case-sensitive file system `/CONFIG.PHP` is simply
            // missing: a single-page site then answers with its app.
            let refused =
                |c: StatusCode| c == StatusCode::NOT_FOUND || c == StatusCode::BAD_REQUEST;
            let app = fallback && code == StatusCode::OK && body == "app";
            assert!(refused(code) || app, "{p} (fallback {fallback}): {code}");
            let (code, _, _) = c.send("h.test", Method::HEAD, p, Bytes::new(), &[]).await;
            assert!(refused(code) || app, "HEAD {p}: {code}");
            let (code, body, _) = c
                .send(
                    "h.test",
                    Method::GET,
                    p,
                    Bytes::new(),
                    &[("range", "bytes=0-2")],
                )
                .await;
            assert!(!body.contains("SEC"), "range {p}: {code} {body}");
            assert!(refused(code) || app, "range {p}: {code}");
        }
    }
    // Neither an index nor a fallback can name one.
    let (_gw, c) = start(site(&d.0, json!({"index": ["config.php"]}))).await;
    assert_eq!(c.get("h.test", "/").await.0, StatusCode::NOT_FOUND);
    let (_gw, c) = start(site(&d.0, json!({"fallback": "/server.key"}))).await;
    let (code, body, _) = c.get("h.test", "/anything").await;
    assert_eq!(code, StatusCode::NOT_FOUND);
    assert!(!body.contains("SECRET"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ranges_and_conditional_requests() {
    let d = Dir::new("ranges");
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    d.put("big.bin", &data);
    let (_gw, c) = start(site(&d.0, json!({}))).await;

    let (code, body, h) = c
        .send_bytes("h.test", "/big.bin", &[("range", "bytes=100-199")])
        .await;
    assert_eq!(code, StatusCode::PARTIAL_CONTENT);
    assert_eq!(body, &data[100..200]);
    assert_eq!(h["content-range"], "bytes 100-199/200000");
    let (code, body, _) = c
        .send_bytes("h.test", "/big.bin", &[("range", "bytes=-10")])
        .await;
    assert_eq!(
        (code, body.as_slice()),
        (StatusCode::PARTIAL_CONTENT, &data[199_990..])
    );
    let (code, body, _) = c
        .send_bytes("h.test", "/big.bin", &[("range", "bytes=70000-")])
        .await;
    assert_eq!((code, body.len()), (StatusCode::PARTIAL_CONTENT, 130_000));
    assert_eq!(body, &data[70_000..]);
    let (code, _, h) = c
        .send_bytes("h.test", "/big.bin", &[("range", "bytes=300000-")])
        .await;
    assert_eq!(code, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(h["content-range"], "bytes */200000");
    let (code, body, _) = c.send_bytes("h.test", "/big.bin", &[]).await;
    assert_eq!((code, body.len()), (StatusCode::OK, 200_000));
    assert_eq!(body, data);

    let (_, _, h) = c.send_bytes("h.test", "/big.bin", &[]).await;
    let etag = h["etag"].to_str().expect("etag").to_owned();
    let lm = h["last-modified"].to_str().expect("date").to_owned();
    let (code, body, _) = c
        .send_bytes("h.test", "/big.bin", &[("if-none-match", &etag)])
        .await;
    assert_eq!((code, body.len()), (StatusCode::NOT_MODIFIED, 0));
    let weak = format!("W/{etag}");
    let (code, _, _) = c
        .send_bytes(
            "h.test",
            "/big.bin",
            &[("if-none-match", &format!("\"x\", {weak}"))],
        )
        .await;
    assert_eq!(code, StatusCode::NOT_MODIFIED);
    let (code, _, _) = c
        .send_bytes("h.test", "/big.bin", &[("if-modified-since", &lm)])
        .await;
    assert_eq!(code, StatusCode::NOT_MODIFIED);
    let (code, _, _) = c
        .send_bytes(
            "h.test",
            "/big.bin",
            &[("if-none-match", "\"other\""), ("if-modified-since", &lm)],
        )
        .await;
    assert_eq!(code, StatusCode::OK, "If-None-Match decides alone");
    // If-Range with a stale validator: the whole file.
    let (code, body, _) = c
        .send_bytes(
            "h.test",
            "/big.bin",
            &[("range", "bytes=0-9"), ("if-range", "\"stale\"")],
        )
        .await;
    assert_eq!((code, body.len()), (StatusCode::OK, 200_000));
    let (code, _, _) = c
        .send_bytes(
            "h.test",
            "/big.bin",
            &[("range", "bytes=0-9"), ("if-range", &etag)],
        )
        .await;
    assert_eq!(code, StatusCode::PARTIAL_CONTENT);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_page_fallback() {
    let d = Dir::new("spa");
    d.put("index.html", b"app");
    d.put("asset.js", b"js");
    let (_gw, c) = start(site(&d.0, json!({"fallback": "/index.html"}))).await;
    let (code, body, _) = c.get("h.test", "/settings/profile").await;
    assert_eq!((code, body.as_str()), (StatusCode::OK, "app"));
    assert_eq!(c.get("h.test", "/asset.js").await.1, "js");
    assert_eq!(
        c.get("h.test", "/.env").await.0,
        StatusCode::NOT_FOUND,
        "hidden stays hidden"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_static_sites_are_refused() {
    let gw = Gateway::new(None);
    for bad in [
        json!({"type": "static", "root": "relative/dir"}),
        json!({"type": "static", "root": "/srv", "index": ["../x"]}),
        json!({"type": "static", "root": "/srv", "index": [".hidden"]}),
        json!({"type": "static", "root": "/srv", "fallback": "no-slash"}),
        json!({"type": "static", "root": "/srv", "cache_control": "a\nb"}),
    ] {
        let cfg = json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "routes": [{"id": "s", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"], "action": bad}]
        });
        let parsed: Result<ployrix_gateway_config::GatewayConfig, _> = serde_json::from_value(cfg);
        if let Ok(c) = parsed {
            assert!(gw.apply(c).await.is_err(), "{bad}");
        }
    }
}

#[cfg(feature = "compression")]
mod compression {
    use super::*;
    use std::io::Read;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[cfg(feature = "brotli")]
    fn unbrotli(b: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        brotli::Decompressor::new(b, 4096)
            .read_to_end(&mut out)
            .expect("valid brotli");
        out
    }

    fn ungzip(b: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(b)
            .read_to_end(&mut out)
            .expect("valid gzip");
        out
    }

    fn compressed_site(root: &Path) -> serde_json::Value {
        let mut cfg = site(root, json!({}));
        cfg["routes"][0]["middlewares"]["compress"] = json!(true);
        cfg
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn text_is_compressed_for_clients_that_accept_it() {
        let d = Dir::new("compress");
        let page = "<p>hello compression</p>\n".repeat(400);
        d.put("index.html", page.as_bytes());
        d.put("tiny.css", b"a{}");
        d.put("img.png", &vec![7u8; 5000]);
        let (_gw, c) = start(compressed_site(&d.0)).await;

        #[cfg(feature = "brotli")]
        {
            let (_, body, h) = c
                .send_bytes("h.test", "/", &[("accept-encoding", "gzip, br")])
                .await;
            assert_eq!(h["content-encoding"], "br");
            assert_eq!(unbrotli(&body), page.as_bytes());
        }
        let (code, body, h) = c
            .send_bytes("h.test", "/", &[("accept-encoding", "gzip")])
            .await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(h["content-encoding"], "gzip");
        assert_eq!(h["vary"], "accept-encoding");
        assert!(h["etag"].to_str().expect("etag").starts_with("W/\""));
        assert!(!h.contains_key("accept-ranges"));
        assert!(body.len() < page.len() / 10, "{} bytes", body.len());
        assert_eq!(ungzip(&body), page.as_bytes());

        // Identity: the plain file, and still Vary.
        let (_, body, h) = c.send_bytes("h.test", "/", &[]).await;
        assert!(!h.contains_key("content-encoding"));
        assert_eq!(h["vary"], "accept-encoding");
        assert_eq!(body, page.as_bytes());

        // Small, binary, ranged and HEAD answers stay as they are.
        let (_, body, h) = c
            .send_bytes("h.test", "/tiny.css", &[("accept-encoding", "br, gzip")])
            .await;
        assert!(!h.contains_key("content-encoding"));
        assert_eq!(body, b"a{}");
        let (_, _, h) = c
            .send_bytes("h.test", "/img.png", &[("accept-encoding", "br, gzip")])
            .await;
        assert!(!h.contains_key("content-encoding"));
        let (code, body, h) = c
            .send_bytes(
                "h.test",
                "/",
                &[("accept-encoding", "br, gzip"), ("range", "bytes=0-9")],
            )
            .await;
        assert_eq!(code, StatusCode::PARTIAL_CONTENT);
        assert!(!h.contains_key("content-encoding"));
        assert_eq!(body, &page.as_bytes()[..10]);
        let (_, body, h) = c
            .send(
                "h.test",
                Method::HEAD,
                "/",
                Bytes::new(),
                &[("accept-encoding", "br, gzip")],
            )
            .await;
        assert!(!h.contains_key("content-encoding") && body.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn proxied_streams_are_compressed_as_they_arrive() {
        // A backend that sends a chunked text body in two parts a second
        // apart, then an already encoded and an event-stream response.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = l.local_addr().expect("addr");
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let part = "streamed text ".repeat(200);
                    if req.starts_with("GET /stream") {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n")
                            .await;
                        let _ = s
                            .write_all(format!("{:x}\r\n{part}\r\n", part.len()).as_bytes())
                            .await;
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        let _ = s
                            .write_all(
                                format!("{:x}\r\n{part}\r\n0\r\n\r\n", part.len()).as_bytes(),
                            )
                            .await;
                    } else if req.starts_with("GET /encoded") {
                        let _ = s
                            .write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n{part}", part.len()).as_bytes())
                            .await;
                    } else {
                        let _ = s
                            .write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{part}", part.len()).as_bytes())
                            .await;
                    }
                });
            }
        });
        let gw = Gateway::new(None);
        gw.apply(config(json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": addr.to_string()}]}],
            "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                        "middlewares": {"compress": true},
                        "action": {"type": "forward", "upstream": "u"}}]
        })))
        .await
        .expect("apply");
        let gaddr = gw.listener_addr("web").await.expect("addr");

        // The first part arrives (compressed) before the second is sent.
        let mut s = tokio::net::TcpStream::connect(gaddr)
            .await
            .expect("connect");
        s.write_all(b"GET /stream HTTP/1.1\r\nHost: h.test\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n")
            .await
            .expect("write");
        let started = std::time::Instant::now();
        let mut first = vec![0u8; 8192];
        let n = s.read(&mut first).await.expect("read");
        let mut got = first[..n].to_vec();
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s.read(&mut first).await.expect("read");
            got.extend_from_slice(&first[..n]);
        }
        let head = String::from_utf8_lossy(&got).to_lowercase();
        assert!(head.contains("content-encoding: gzip"), "{head}");
        let body_start = got.windows(4).position(|w| w == b"\r\n\r\n").expect("head") + 4;
        if got.len() == body_start {
            let n = tokio::time::timeout(Duration::from_millis(800), s.read(&mut first))
                .await
                .expect("first part before the second is sent")
                .expect("read");
            assert!(n > 0);
        }
        assert!(started.elapsed() < Duration::from_millis(900));
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).await.expect("rest");

        let c = HttpClient::new(gaddr);
        let (_, body, h) = c
            .send_bytes("h.test", "/stream", &[("accept-encoding", "gzip")])
            .await;
        assert_eq!(h["content-encoding"], "gzip");
        assert_eq!(ungzip(&body), "streamed text ".repeat(400).as_bytes());
        let (_, body, h) = c
            .send_bytes("h.test", "/encoded", &[("accept-encoding", "br, gzip")])
            .await;
        assert_eq!(
            h["content-encoding"], "gzip",
            "an encoded body is never re-encoded"
        );
        assert_eq!(body, "streamed text ".repeat(200).as_bytes());
        let (_, _, h) = c
            .send_bytes("h.test", "/events", &[("accept-encoding", "br, gzip")])
            .await;
        assert!(
            !h.contains_key("content-encoding"),
            "event streams stay plain"
        );
    }
}

mod php {
    use super::*;
    use std::collections::BTreeMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A FastCGI responder standing in for PHP-FPM. It answers with the
    /// CGI variables and the body it received; `/stall.php` never reads
    /// the body; `/busy.php` answers "overloaded".
    /// With FCGI_KEEP_CONN it serves further requests on the connection,
    /// except after `/close.php`. Returns the count of connections taken.
    async fn fake_fpm(sock: PathBuf) -> Arc<FpmCounts> {
        fake_fpm_with(sock, 1_000).await
    }

    /// Connections the fake FPM accepted.
    #[derive(Default)]
    struct FpmCounts {
        accepted: std::sync::atomic::AtomicUsize,
    }

    /// Serves at most `workers` connections at a time, like FPM's
    /// `pm.max_children`: a connection beyond them waits for a free one.
    async fn fake_fpm_with(sock: PathBuf, workers: usize) -> Arc<FpmCounts> {
        use std::sync::atomic::Ordering::SeqCst;
        let pool = Arc::new(tokio::sync::Semaphore::new(workers));
        let l = tokio::net::UnixListener::bind(&sock).expect("bind");
        let counts = Arc::new(FpmCounts::default());
        let count = counts.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                count.accepted.fetch_add(1, SeqCst);
                let pool = pool.clone();
                tokio::spawn(async move {
                    let _worker = pool.acquire_owned().await.expect("workers");
                    loop {
                        let mut params = Vec::new();
                        let mut stdin = Vec::new();
                        let mut params_done = false;
                        let mut keep = false;
                        loop {
                            let mut h = [0u8; 8];
                            if s.read_exact(&mut h).await.is_err() {
                                return;
                            }
                            let len = usize::from(u16::from_be_bytes([h[4], h[5]]));
                            let mut c = vec![0u8; len + usize::from(h[6])];
                            s.read_exact(&mut c).await.expect("content");
                            c.truncate(len);
                            match h[1] {
                                1 => keep = c[2] & 1 == 1,
                                4 if len == 0 => {
                                    params_done = true;
                                    let vars = decode(&params);
                                    if vars.get("SCRIPT_NAME").map(String::as_str)
                                        == Some("/stall.php")
                                    {
                                        tokio::time::sleep(Duration::from_secs(30)).await;
                                        return;
                                    }
                                }
                                4 => params.extend_from_slice(&c),
                                5 if len == 0 && params_done => break,
                                5 => stdin.extend_from_slice(&c),
                                _ => {}
                            }
                        }
                        let vars = decode(&params);
                        let mut out = Vec::new();
                        let rec = |out: &mut Vec<u8>, kind: u8, data: &[u8]| {
                            out.extend_from_slice(&[1, kind, 0, 1]);
                            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
                            out.extend_from_slice(&[3, 0]);
                            out.extend_from_slice(data);
                            out.extend_from_slice(&[0, 0, 0]);
                        };
                        if vars.get("SCRIPT_NAME").map(String::as_str) == Some("/busy.php") {
                            rec(&mut out, 3, &[0, 0, 0, 0, 2, 0, 0, 0]);
                            let _ = s.write_all(&out).await;
                            return;
                        }
                        let mut body = String::new();
                        for (k, v) in &vars {
                            body.push_str(&format!("{k}={v}\n"));
                        }
                        body.push_str(&format!("STDIN={}", String::from_utf8_lossy(&stdin)));
                        rec(&mut out, 6, b"Status: 201 Created\r\nX-Php: 1\r\nContent-Type: text/plain\r\nContent-Length: 1\r\n\r\n");
                        let (a, b) = body.as_bytes().split_at(body.len() / 2);
                        for c in a.chunks(60_000) {
                            rec(&mut out, 6, c);
                        }
                        rec(&mut out, 7, b"PHP Warning: something");
                        for c in b.chunks(60_000) {
                            rec(&mut out, 6, c);
                        }
                        rec(&mut out, 6, b"");
                        rec(&mut out, 3, &[0, 0, 0, 0, 0, 0, 0, 0]);
                        let _ = s.write_all(&out).await;
                        if !keep
                            || vars.get("SCRIPT_NAME").map(String::as_str) == Some("/close.php")
                        {
                            return;
                        }
                    }
                });
            }
        });
        counts
    }

    fn decode(mut c: &[u8]) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        let take = |c: &mut &[u8]| -> usize {
            if c[0] < 128 {
                let n = usize::from(c[0]);
                *c = &c[1..];
                n
            } else {
                let n = (u32::from_be_bytes([c[0], c[1], c[2], c[3]]) & 0x7fff_ffff) as usize;
                *c = &c[4..];
                n
            }
        };
        while !c.is_empty() {
            let k = take(&mut c);
            let v = take(&mut c);
            out.insert(
                String::from_utf8_lossy(&c[..k]).into_owned(),
                String::from_utf8_lossy(&c[k..k + v]).into_owned(),
            );
            c = &c[k + v..];
        }
        out
    }

    fn vars(body: &str) -> BTreeMap<String, String> {
        body.lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect()
    }

    fn php_site(root: &Path, fpm: &str, limits: serde_json::Value) -> serde_json::Value {
        json!({
            "version": 1,
            "limits": limits,
            "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
            "routes": [{"id": "p", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                        "action": {"type": "php", "root": root, "fpm": fpm,
                                   "fpm_root": "/var/www/html",
                                   "front_controller": "/index.php",
                                   "no_php_under": ["/wp-content/uploads"]}}]
        })
    }

    fn wordpressish() -> Dir {
        let d = Dir::new("php");
        d.put("index.php", b"<?php // front");
        d.put("info.php", b"<?php phpinfo();");
        d.put("style.css", b"body{}");
        d.put("wp-config.php.bak", b"DB_PASSWORD");
        d.put("wp-content/uploads/evil.php", b"<?php system($_GET[1]);");
        d.put(".user.ini", b"auto_prepend_file=x");
        d.put("docs/index.php", b"<?php // docs");
        d
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn scripts_run_in_fpm_and_files_are_served() {
        let d = wordpressish();
        let sock = d.0.join("fpm.sock");
        let _ = fake_fpm(sock.clone()).await;
        let (gw, c) = start(php_site(
            &d.0,
            &format!("unix:{}", sock.display()),
            json!({}),
        ))
        .await;
        let addr = gw.listener_addr("web").await.expect("addr");

        let (code, body, h) = c
            .send(
                "h.test",
                Method::GET,
                "/",
                Bytes::new(),
                &[
                    ("proxy", "http://evil:1"),
                    ("x_forwarded_for", "6.6.6.6"),
                    ("x-custom", "v"),
                ],
            )
            .await;
        assert_eq!(code, StatusCode::CREATED);
        assert_eq!(h["x-php"], "1");
        assert!(!h.contains_key("content-length") || h["content-length"] != "1");
        let v = vars(&body);
        assert_eq!(v["SCRIPT_FILENAME"], "/var/www/html/index.php");
        assert_eq!(v["SCRIPT_NAME"], "/index.php");
        assert_eq!(v["REQUEST_URI"], "/");
        assert_eq!(v["DOCUMENT_ROOT"], "/var/www/html");
        assert_eq!(v["REMOTE_ADDR"], "127.0.0.1");
        assert_eq!(v["HTTP_HOST"], "h.test");
        assert_eq!(v["SERVER_NAME"], "h.test");
        assert_eq!(v["HTTP_X_CUSTOM"], "v");
        assert_eq!(v["HTTP_X_FORWARDED_FOR"], "127.0.0.1");
        assert_eq!(v["REQUEST_SCHEME"], "http");
        assert!(!v.contains_key("HTTP_PROXY"), "httpoxy");
        assert!(!v.contains_key("HTTPS"));
        assert_eq!(v["STDIN"], "");

        // Pretty permalinks go to the front controller with the original URI.
        let (_, body, _) = c.get("h.test", "/2024/hello-world/?x=1&y=%20").await;
        let v = vars(&body);
        assert_eq!(v["SCRIPT_NAME"], "/index.php");
        assert_eq!(v["REQUEST_URI"], "/2024/hello-world/?x=1&y=%20");
        assert_eq!(v["QUERY_STRING"], "x=1&y=%20");
        assert_eq!(v["DOCUMENT_URI"], "/2024/hello-world/");
        // A path that names a file then a script: the file is not run.
        let (_, body, _) = c.get("h.test", "/style.css/x.php").await;
        assert_eq!(vars(&body)["SCRIPT_NAME"], "/index.php");
        assert_eq!(
            vars(&c.get("h.test", "/info.php").await.1)["SCRIPT_NAME"],
            "/info.php"
        );
        assert_eq!(
            vars(&c.get("h.test", "/docs/").await.1)["SCRIPT_NAME"],
            "/docs/index.php"
        );

        let (code, body, _) = c.get("h.test", "/style.css").await;
        assert_eq!((code, body.as_str()), (StatusCode::OK, "body{}"));
        for p in [
            "/wp-config.php.bak",
            "/wp-content/uploads/evil.php",
            // Spelled with extra slashes (the file system ignores them).
            "/wp-content//uploads/evil.php",
            "//wp-content/uploads//evil.php",
            "/wp-content/%2Fuploads/evil.php",
            "/.user.ini",
            "/fpm.sock",
        ] {
            let (code, body, _) = c.get("h.test", p).await;
            assert!(
                !body.contains("DB_PASSWORD") && !body.contains("system("),
                "{p}"
            );
            if p != "/fpm.sock" {
                // An encoded slash is refused before any lookup (400).
                assert!(
                    code == StatusCode::NOT_FOUND || code == StatusCode::BAD_REQUEST,
                    "{p}: {code}"
                );
            }
        }

        // Bodies: with a length, and chunked (buffered for CGI).
        let (_, body, _) = c
            .send(
                "h.test",
                Method::POST,
                "/info.php",
                Bytes::from_static(b"a=1&b=2"),
                &[("content-type", "application/x-www-form-urlencoded")],
            )
            .await;
        let v = vars(&body);
        assert_eq!(v["CONTENT_LENGTH"], "7");
        assert_eq!(v["CONTENT_TYPE"], "application/x-www-form-urlencoded");
        assert_eq!(v["REQUEST_METHOD"], "POST");
        assert_eq!(v["STDIN"], "a=1&b=2");
        let out = raw(
            addr,
            b"POST /info.php HTTP/1.1\r\nHost: h.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n4\r\ndefg\r\n0\r\n\r\n",
            Duration::from_secs(3),
        )
        .await;
        assert!(out.contains("CONTENT_LENGTH=7"), "{out}");
        assert!(out.contains("STDIN=abcdefg"), "{out}");
        // A large body streams through.
        let big = vec![b'z'; 300_000];
        let (_, body, _) = c
            .send("h.test", Method::POST, "/info.php", Bytes::from(big), &[])
            .await;
        assert!(body.contains(&format!("STDIN={}", "z".repeat(300_000))));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn kept_connections_are_reused_within_the_limit() {
        let d = wordpressish();
        d.put("close.php", b"<?php");
        let sock = d.0.join("fpm.sock");
        let counts = fake_fpm_with(sock.clone(), 2).await;
        let mut cfg = php_site(&d.0, &format!("unix:{}", sock.display()), json!({}));
        cfg["routes"][0]["action"]["max_connections"] = json!(2);
        let (gw, c) = start(cfg).await;
        let taken = || counts.accepted.load(std::sync::atomic::Ordering::SeqCst);
        for _ in 0..20 {
            let (code, body, _) = c.get("h.test", "/info.php").await;
            assert_eq!(code, StatusCode::CREATED);
            assert_eq!(vars(&body)["SCRIPT_NAME"], "/info.php");
        }
        assert_eq!(taken(), 1, "one connection for sequential requests");
        // Small bodies with a length go over the kept connection too.
        let (_, body, _) = c
            .send(
                "h.test",
                Method::POST,
                "/info.php",
                Bytes::from_static(b"a=1"),
                &[],
            )
            .await;
        assert_eq!(vars(&body)["STDIN"], "a=1");
        assert_eq!(vars(&body)["CONTENT_LENGTH"], "3");
        assert_eq!(taken(), 1);
        // PHP closes the connection after a request: the next one opens anew.
        assert_eq!(c.get("h.test", "/close.php").await.0, StatusCode::CREATED);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(c.get("h.test", "/info.php").await.0, StatusCode::CREATED);
        assert_eq!(taken(), 2);
        // Concurrent requests never hold more than two connections.
        let addr = gw.listener_addr("web").await.expect("addr");
        let tasks: Vec<_> = (0..24)
            .map(|_| {
                tokio::spawn(
                    async move { HttpClient::new(addr).get("h.test", "/info.php").await.0 },
                )
            })
            .collect();
        for t in tasks {
            assert_eq!(t.await.expect("task"), StatusCode::CREATED);
        }
        assert!(taken() <= 3, "{} connections", taken());
        // A large body streams on a connection of its own, which counts
        // against the limit: with both kept connections idle, one of them
        // is closed for it instead of the upload waiting for a worker.
        let big = vec![b'q'; 200_000];
        let (_, body, _) = tokio::time::timeout(
            Duration::from_secs(3),
            c.send("h.test", Method::POST, "/info.php", Bytes::from(big), &[]),
        )
        .await
        .expect("the upload is not left waiting behind idle connections");
        assert!(body.contains(&format!("STDIN={}", "q".repeat(200_000))));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn fpm_failures_map_to_gateway_errors() {
        let d = wordpressish();
        d.put("busy.php", b"<?php");
        d.put("stall.php", b"<?php");
        let sock = d.0.join("fpm.sock");
        // Nothing listens yet: 502.
        let cfg = php_site(
            &d.0,
            &format!("unix:{}", sock.display()),
            json!({"request_body_idle_timeout_ms": 1000}),
        );
        let (gw, c) = start(cfg).await;
        let addr = gw.listener_addr("web").await.expect("addr");
        assert_eq!(c.get("h.test", "/").await.0, StatusCode::BAD_GATEWAY);
        let _ = fake_fpm(sock).await;
        assert_eq!(
            c.get("h.test", "/busy.php").await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        // PHP stops reading a large body: 504 within the idle timeout.
        let total = 8 * 1024 * 1024;
        let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let head = format!(
            "POST /stall.php HTTP/1.1\r\nHost: h.test\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n"
        );
        let (mut rd, mut wr) = s.split();
        let started = std::time::Instant::now();
        let writer = async {
            let _ = wr.write_all(head.as_bytes()).await;
            let chunk = vec![b'x'; 64 * 1024];
            for _ in 0..(total / chunk.len()) {
                if wr.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            std::future::pending::<()>().await;
        };
        let reader = async {
            let mut out = Vec::new();
            let mut buf = [0u8; 1024];
            let _ = tokio::time::timeout(Duration::from_secs(10), async {
                while !out.windows(4).any(|w| w == b"\r\n\r\n") {
                    match rd.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => out.extend_from_slice(&buf[..n]),
                    }
                }
            })
            .await;
            String::from_utf8_lossy(&out).into_owned()
        };
        let out = tokio::select! {
            out = reader => out,
            () = writer => unreachable!(),
        };
        assert!(out.starts_with("HTTP/1.1 504"), "{out}");
        assert!(
            started.elapsed() < Duration::from_secs(6),
            "{:?}",
            started.elapsed()
        );
    }
}
