//! What the gateway says of the folders sites are served from (`POST
//! /folder`, and `folder_problems` in `GET /status`): visitors of a site
//! whose folder it cannot open only see pages that are not there.
#![cfg(all(unix, feature = "hosting"))]

mod common;

use bytes::Bytes;
use common::*;
use http::{Method, StatusCode};
use ployrix_gateway::Gateway;
use ployrix_gateway::admin::{self, AdminToken};
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

struct Admin(HttpClient);

impl Admin {
    async fn of(gw: &Arc<Gateway>) -> Self {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = l.local_addr().expect("addr");
        let token = Some(AdminToken::new(TOKEN).expect("token"));
        tokio::spawn(admin::serve(l, gw.clone(), token));
        Self(HttpClient::new(addr))
    }

    async fn ask(&self, method: Method, path: &str, body: &Value) -> (StatusCode, Value) {
        let body = Bytes::from(body.to_string());
        let auth = format!("Bearer {TOKEN}");
        let headers = [("authorization", auth.as_str())];
        let (code, out, _) = self.0.send("admin", method, path, body, &headers).await;
        (code, serde_json::from_str(&out).unwrap_or(Value::Null))
    }

    async fn folder(&self, path: &Path) -> Value {
        let (code, v) = self
            .ask(Method::POST, "/folder", &json!({"path": path}))
            .await;
        assert_eq!(code, StatusCode::OK, "{}: {v}", path.display());
        v
    }

    async fn problems(&self) -> Value {
        let (code, v) = self.ask(Method::GET, "/status", &Value::Null).await;
        assert_eq!(code, StatusCode::OK, "{v}");
        v["folder_problems"].clone()
    }
}

/// Whether nobody but root could open it: for root there is no such thing.
fn is_shut(path: &Path) -> bool {
    std::fs::File::open(path).is_err()
}

fn shut(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("mode");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_can_be_looked_at_before_a_site_is_made_of_it() {
    let dir = TempDir::new("folders");
    let folder = |name: &str, files: &[&str]| {
        let p = dir.0.join(name);
        std::fs::create_dir_all(&p).expect("folder");
        for f in files {
            std::fs::write(p.join(f), "x").expect("file");
        }
        p
    };
    let admin = Admin::of(&Gateway::new(None)).await;

    let site = folder("site", &["index.html", "logo.png"]);
    assert_eq!(
        admin.folder(&site).await,
        json!({"state": "open", "start": ["index.html"], "unreadable": []})
    );
    // PHP, which a site of files does not run.
    let php = folder("php", &["index.php", "wp-login.php"]);
    assert_eq!(admin.folder(&php).await["start"], json!(["index.php"]));
    let empty = admin.folder(&folder("empty", &[])).await;
    assert_eq!(
        empty,
        json!({"state": "open", "start": [], "unreadable": []})
    );

    let gone = admin.folder(&dir.0.join("sitee")).await;
    assert_eq!(gone["state"], "missing", "{gone}");
    let why = gone["error"].as_str().expect("why");
    assert!(why.contains("No such file"), "{why}");
    let file = admin.folder(&site.join("logo.png")).await;
    assert_eq!(file["state"], "refused");
    assert_eq!(file["error"], "not a folder");

    let closed = folder("closed", &["index.html"]);
    shut(&closed.join("index.html"), 0o000);
    if is_shut(&closed.join("index.html")) {
        assert_eq!(
            admin.folder(&closed).await,
            json!({"state": "open", "start": [], "unreadable": ["index.html"]})
        );
        shut(&closed, 0o000);
        let v = admin.folder(&closed).await;
        assert_eq!(v["state"], "refused", "{v}");
        let why = v["error"].as_str().expect("why");
        assert!(why.contains("Permission denied"), "{why}");
        shut(&closed, 0o755);
    }

    // It has to be a whole path, and only who has the token may ask.
    for wrong in [
        json!({"path": "srv/www"}),
        json!({}),
        json!({"path": site, "x": 1}),
    ] {
        let (code, v) = admin.ask(Method::POST, "/folder", &wrong).await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "{wrong}: {v}");
    }
    let (code, _) = admin.ask(Method::GET, "/folder", &Value::Null).await;
    assert_eq!(code, StatusCode::METHOD_NOT_ALLOWED);
    let body = Bytes::from(json!({"path": site}).to_string());
    let (code, _, _) = admin
        .0
        .send("admin", Method::POST, "/folder", body, &[])
        .await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_status_names_the_folders_that_cannot_be_opened() {
    let dir = TempDir::new("folder-problems");
    let (there, gone) = (dir.0.join("there"), dir.0.join("gone"));
    std::fs::create_dir_all(&there).expect("folder");
    let site = |id: &str, action: Value| {
        json!({"id": id, "tenant": "t", "listeners": ["web"],
               "hosts": [format!("{id}.test")], "action": action})
    };
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "routes": [
            site("well", json!({"type": "static", "root": there})),
            site("shop", json!({"type": "static", "root": gone})),
            site("blog", json!({"type": "php", "root": gone, "fpm": "127.0.0.1:9"})),
        ],
    })))
    .await
    .expect("apply");
    let admin = Admin::of(&gw).await;

    let problems = admin.problems().await;
    assert_eq!(problems.as_array().map(Vec::len), Some(1), "{problems}");
    assert_eq!(problems[0]["root"], json!(gone));
    assert_eq!(problems[0]["routes"], json!(["shop", "blog"]));
    let why = problems[0]["error"].as_str().expect("why");
    assert!(why.contains("No such file"), "{why}");

    // It is there now, though no visitor has asked for it since.
    std::fs::create_dir_all(&gone).expect("folder");
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert_eq!(admin.problems().await, Value::Null);
}

/// The folder is there, and the gateway's account may not enter it: the
/// permissions that a home directory has. Every page of the site is one that
/// is not there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_status_names_a_folder_that_may_not_be_entered() {
    let dir = TempDir::new("folder-shut");
    let root = dir.0.join("site");
    std::fs::create_dir_all(&root).expect("folder");
    std::fs::write(root.join("index.html"), "a page").expect("file");
    shut(&root, 0o600);
    if !is_shut(&root.join("index.html")) {
        eprintln!("root may enter every folder: nothing tested");
        return;
    }
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "routes": [{"id": "site", "tenant": "t", "listeners": ["web"], "hosts": ["site.test"],
                    "action": {"type": "static", "root": root}}],
    })))
    .await
    .expect("apply");
    let admin = Admin::of(&gw).await;
    let at = gw.listener_addr("web").await.expect("listener");
    let page = async || {
        let visitor = HttpClient::new(at);
        let sent = visitor.send("site.test", Method::GET, "/", Bytes::new(), &[]);
        sent.await.0
    };
    assert_eq!(page().await, StatusCode::NOT_FOUND);
    let problems = admin.problems().await;
    assert_eq!(problems[0]["root"], json!(root), "{problems}");
    assert_eq!(problems[0]["routes"], json!(["site"]));
    let why = problems[0]["error"].as_str().expect("why");
    assert!(why.contains("Permission denied"), "{why}");

    shut(&root, 0o755);
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert_eq!(admin.problems().await, Value::Null);
    assert_eq!(page().await, StatusCode::OK);
}
