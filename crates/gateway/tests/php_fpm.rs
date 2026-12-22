//! PHP sites against a real PHP-FPM (the official `php:8.4-fpm-alpine`
//! image) in Docker: front controller, $_SERVER, forms, uploads, raw
//! bodies, status codes, cookies, redirects, streamed and large output.
//!
//! Skipped (passes with a note) when Docker is not reachable. The
//! container carries the label `ployrix.test.run=<run id>` and is removed
//! by name at the end.

#![cfg(feature = "hosting")]

mod common;

use bytes::Bytes;
use common::*;
use http::{Method, StatusCode};
use ployrix_gateway::Gateway;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::process::Command;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const FPM: &str = "php:8.4-fpm-alpine";

fn docker(args: &[&str]) -> Result<String, String> {
    let out = Command::new("docker")
        .args(args)
        .output()
        .map_err(|e| format!("docker: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        Err(format!(
            "docker {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

struct Container(String);
impl Drop for Container {
    fn drop(&mut self) {
        let _ = docker(&["rm", "-f", &self.0]);
    }
}

const APP: &str = r#"<?php
$mode = $_GET['mode'] ?? '';
if ($mode === 'redirect') { header('Location: /elsewhere'); exit; }
if ($mode === 'teapot') {
    http_response_code(418);
    setcookie('a', '1');
    setcookie('b', '2');
    header('X-App: yes');
    echo 'short and stout';
    exit;
}
if ($mode === 'stream') {
    header('Content-Type: text/plain');
    echo "first\n"; flush();
    sleep(1);
    echo "second\n";
    exit;
}
if ($mode === 'big') { header('Content-Type: text/plain'); echo str_repeat('0123456789', 200000); exit; }
if ($mode === 'error') { error_log('something went wrong'); http_response_code(500); echo 'failed'; exit; }
header('Content-Type: application/json');
$keys = ['SCRIPT_NAME', 'SCRIPT_FILENAME', 'REQUEST_URI', 'QUERY_STRING', 'REQUEST_METHOD',
         'REMOTE_ADDR', 'HTTP_HOST', 'SERVER_NAME', 'SERVER_PORT', 'HTTPS', 'CONTENT_TYPE',
         'CONTENT_LENGTH', 'PATH_INFO', 'DOCUMENT_ROOT', 'HTTP_X_CUSTOM', 'HTTP_REMOTE_USER'];
$server = [];
foreach ($keys as $k) { if (isset($_SERVER[$k])) $server[$k] = $_SERVER[$k]; }
$files = [];
foreach ($_FILES as $n => $f) {
    $files[$n] = ['name' => $f['name'], 'size' => $f['size'], 'error' => $f['error'],
                  'sha1' => $f['error'] === 0 ? sha1_file($f['tmp_name']) : null];
}
echo json_encode(['server' => $server, 'get' => $_GET, 'post' => $_POST, 'files' => $files,
                  'raw' => file_get_contents('php://input'),
                  'cookie' => $_COOKIE]);
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_php_application_runs_through_fpm() {
    if docker(&["info", "--format", "{{.ServerVersion}}"]).is_err() {
        eprintln!("skipped: Docker is not reachable");
        return;
    }
    if docker(&["image", "inspect", FPM, "--format", "{{.Id}}"]).is_err() {
        eprintln!("skipped: image {FPM} is not present (docker pull {FPM})");
        return;
    }
    let run = format!(
        "pgw-php-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis()
    );
    let dir = TempDir::new("php");
    let root = dir.path().canonicalize().expect("canonical");
    std::fs::write(root.join("index.php"), APP).expect("write");
    std::fs::write(
        root.join("hello.php"),
        "<?php echo 'hello from ' . PHP_VERSION;",
    )
    .expect("write");
    std::fs::write(root.join("logo.svg"), "<svg/>").expect("write");
    std::fs::create_dir_all(root.join("uploads")).expect("mkdir");
    std::fs::write(root.join("uploads/shell.php"), "<?php echo 'RAN';").expect("write");
    // A folder link to the uploads must not make their scripts runnable.
    std::os::unix::fs::symlink("uploads", root.join("u")).expect("symlink");
    let _c = Container(run.clone());
    docker(&[
        "run",
        "-d",
        "--name",
        &run,
        "--label",
        &format!("ployrix.test.run={run}"),
        "-p",
        "127.0.0.1::9000",
        "-v",
        &format!("{}:/var/www/html:ro", root.display()),
        FPM,
    ])
    .expect("start php-fpm");
    let port = docker(&["port", &run, "9000/tcp"]).expect("port");
    let fpm: SocketAddr = port
        .lines()
        .next()
        .expect("mapping")
        .parse()
        .expect("address");
    let mut up = false;
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(fpm).await.is_ok() {
            up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(up, "php-fpm did not start");

    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "routes": [{"id": "wp", "tenant": "t", "listeners": ["web"], "hosts": ["blog.test"],
                    "action": {"type": "php", "root": root, "fpm": fpm.to_string(),
                               "fpm_root": "/var/www/html",
                               "front_controller": "/index.php",
                               "no_php_under": ["/uploads"]}}]
    })))
    .await
    .expect("apply");
    let addr = gw.listener_addr("web").await.expect("addr");
    let c = HttpClient::new(addr);
    // FPM may accept before its workers are ready.
    let mut ready = false;
    for _ in 0..50 {
        if c.get("blog.test", "/hello.php").await.0 == StatusCode::OK {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "php-fpm never answered");
    assert!(
        c.get("blog.test", "/hello.php")
            .await
            .1
            .starts_with("hello from 8.4")
    );

    // Front controller with the original URI, query and custom headers.
    let (code, body, _) = c
        .send(
            "blog.test",
            Method::GET,
            "/2026/12/hello-world/?p=1&q=a%20b",
            Bytes::new(),
            &[("x-custom", "v"), ("cookie", "s=1; t=2")],
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let v: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(v["server"]["SCRIPT_NAME"], "/index.php");
    assert_eq!(v["server"]["SCRIPT_FILENAME"], "/var/www/html/index.php");
    assert_eq!(
        v["server"]["REQUEST_URI"],
        "/2026/12/hello-world/?p=1&q=a%20b"
    );
    assert_eq!(v["get"], json!({"p": "1", "q": "a b"}));
    assert_eq!(v["server"]["HTTP_HOST"], "blog.test");
    assert_eq!(v["server"]["HTTP_X_CUSTOM"], "v");
    assert_eq!(v["cookie"], json!({"s": "1", "t": "2"}));
    assert_eq!(v["server"]["REMOTE_ADDR"], "127.0.0.1");
    // PHP reads `.` as `_`: these would be the gateway's Remote-User.
    let (_, body, _) = c
        .send(
            "blog.test",
            Method::GET,
            "/?mode=x",
            Bytes::new(),
            &[("Remote.User", "root"), ("Remote_User", "root")],
        )
        .await;
    let v: Value = serde_json::from_str(&body).expect("json");
    assert!(v["server"].get("HTTP_REMOTE_USER").is_none(), "{body}");
    assert!(v["server"].get("HTTPS").is_none());

    // A form, a raw JSON body, and a chunked body.
    let (_, body, _) = c
        .send(
            "blog.test",
            Method::POST,
            "/",
            Bytes::from_static(b"title=Hi&tags[]=a&tags[]=b"),
            &[("content-type", "application/x-www-form-urlencoded")],
        )
        .await;
    let v: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(v["post"], json!({"title": "Hi", "tags": ["a", "b"]}));
    let (_, body, _) = c
        .send(
            "blog.test",
            Method::PUT,
            "/api",
            Bytes::from_static(br#"{"k":1}"#),
            &[("content-type", "application/json")],
        )
        .await;
    let v: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(v["raw"], r#"{"k":1}"#);
    assert_eq!(v["server"]["REQUEST_METHOD"], "PUT");
    let out = raw(
        addr,
        b"POST /form HTTP/1.1\r\nHost: blog.test\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\na=12\r\n4\r\n&b=3\r\n0\r\n\r\n",
        Duration::from_secs(5),
    )
    .await;
    assert!(out.contains(r#""post":{"a":"12","b":"3"}"#), "{out}");

    // A multipart upload of 2 MB.
    let file: Vec<u8> = (0..2_000_000u32).map(|i| (i % 253) as u8).collect();
    let mut mp = Vec::new();
    mp.extend_from_slice(
        b"--XYZ\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n",
    );
    mp.extend_from_slice(b"--XYZ\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n");
    mp.extend_from_slice(&file);
    mp.extend_from_slice(b"\r\n--XYZ--\r\n");
    let (_, body, _) = c
        .send(
            "blog.test",
            Method::POST,
            "/upload",
            Bytes::from(mp),
            &[("content-type", "multipart/form-data; boundary=XYZ")],
        )
        .await;
    let v: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(v["post"]["note"], "hello");
    assert_eq!(v["files"]["doc"]["size"], 2_000_000);
    assert_eq!(v["files"]["doc"]["error"], 0);
    let sha = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &file);
    let hex: String = sha.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(v["files"]["doc"]["sha1"], hex);

    // Status, headers, cookies, redirects.
    let (code, body, h) = c
        .send("blog.test", Method::GET, "/?mode=teapot", Bytes::new(), &[])
        .await;
    assert_eq!((code.as_u16(), body.as_str()), (418, "short and stout"));
    assert_eq!(h["x-app"], "yes");
    assert_eq!(h.get_all("set-cookie").iter().count(), 2);
    let (code, _, h) = c
        .send(
            "blog.test",
            Method::GET,
            "/?mode=redirect",
            Bytes::new(),
            &[],
        )
        .await;
    assert_eq!(code, StatusCode::FOUND);
    assert_eq!(h["location"], "/elsewhere");
    let (code, body, _) = c.get("blog.test", "/?mode=error").await;
    assert_eq!((code.as_u16(), body.as_str()), (500, "failed"));
    let (_, body, _) = c.get("blog.test", "/?mode=big").await;
    assert_eq!(body.len(), 2_000_000);
    assert!(body.starts_with("0123456789") && body.ends_with("0123456789"));

    // Streamed output arrives as PHP flushes it.
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"GET /?mode=stream HTTP/1.1\r\nHost: blog.test\r\nConnection: close\r\n\r\n")
        .await
        .expect("write");
    let started = std::time::Instant::now();
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    while !String::from_utf8_lossy(&got).contains("first") {
        let n = s.read(&mut buf).await.expect("read");
        assert!(n > 0, "closed early");
        got.extend_from_slice(&buf[..n]);
    }
    assert!(
        started.elapsed() < Duration::from_millis(900),
        "{:?}",
        started.elapsed()
    );
    s.read_to_end(&mut got).await.expect("rest");
    assert!(String::from_utf8_lossy(&got).contains("second"));

    // Static files are served by the gateway; scripts under /uploads never run.
    let (code, body, h) = c.get("blog.test", "/logo.svg").await;
    assert_eq!((code, body.as_str()), (StatusCode::OK, "<svg/>"));
    assert_eq!(h["content-type"], "image/svg+xml");
    for p in ["/uploads/shell.php", "/u/shell.php"] {
        let (code, body, _) = c.get("blog.test", p).await;
        assert_eq!(code, StatusCode::NOT_FOUND, "{p}");
        assert!(!body.contains("RAN"), "{p}");
    }

    // Kept connections (the image's pool has five workers; four kept).
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "routes": [{"id": "wp", "tenant": "t", "listeners": ["web"], "hosts": ["blog.test"],
                    "action": {"type": "php", "root": root, "fpm": fpm.to_string(),
                               "fpm_root": "/var/www/html",
                               "front_controller": "/index.php",
                               "max_connections": 4}}]
    })))
    .await
    .expect("apply");
    for _ in 0..10 {
        assert!(
            c.get("blog.test", "/hello.php")
                .await
                .1
                .starts_with("hello from 8.4")
        );
    }
    let (code, body, _) = c
        .send(
            "blog.test",
            Method::POST,
            "/",
            Bytes::from_static(b"title=Hi&tags[]=a&tags[]=b"),
            &[("content-type", "application/x-www-form-urlencoded")],
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(v["post"], json!({"title": "Hi", "tags": ["a", "b"]}));
    let tasks: Vec<_> = (0..32)
        .map(|_| {
            tokio::spawn(async move {
                let (code, body, _) = HttpClient::new(addr).get("blog.test", "/hello.php").await;
                (code, body.starts_with("hello from 8.4"))
            })
        })
        .collect();
    for t in tasks {
        assert_eq!(t.await.expect("task"), (StatusCode::OK, true));
    }
}
