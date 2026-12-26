//! Static site releases on further nodes (`--content-dir`): a node never
//! activates a document whose roots in its content folder are not committed
//! releases, the panel copies releases with their manifest and SHA-256s,
//! and a node whose content folder is not the panel's sites folder fails
//! its step with the reason while keeping its previous version.

use super::*;
use ployrix_gateway::content::ContentStore;
use std::os::unix::fs::PermissionsExt as _;

/// A plain ustar archive of regular files.
fn tar(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut v = Vec::new();
    for (name, data) in files {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..107].copy_from_slice(b"0000644");
        h[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
        h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        v.extend_from_slice(&h);
        v.extend_from_slice(data);
        v.resize(v.len().div_ceil(512) * 512, 0);
    }
    v.extend_from_slice(&[0u8; 1024]);
    v
}

fn real_tmp(tag: &str) -> PathBuf {
    std::fs::canonicalize(tmpdir(tag)).expect("canonical")
}

async fn release(
    sites: &ployrix_gateway_admin::sites::Sites,
    files: &[(&str, &[u8])],
) -> ployrix_gateway_admin::sites::Release {
    let f = real_tmp("archive").join("a.tar");
    std::fs::write(&f, tar(files)).expect("write");
    sites.upload("blog", &f, "test").await.expect("upload")
}

/// A gateway node with a content folder, its admin API on loopback.
async fn content_node(tag: &str, content: &Path) -> (Arc<Gateway>, SocketAddr, PathBuf) {
    let gw = Gateway::new(Some(tmpdir(&format!("{tag}-state"))));
    gw.set_content(Arc::new(ContentStore::open(content).expect("content")));
    gw.apply(
        ployrix_gateway_config::GatewayConfig::from_json(doc("node.test").to_string().as_bytes())
            .expect("doc"),
    )
    .await
    .expect("apply");
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(admin::serve(
        l,
        gw.clone(),
        Some(AdminToken::new(GW_TOKEN).expect("token")),
    ));
    let token = tmpdir(&format!("{tag}-token")).join("token");
    std::fs::write(&token, GW_TOKEN).expect("token");
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    (gw, addr, token)
}

fn with_root(host: &str, root: &Path) -> Value {
    let mut d = doc(host);
    d["routes"].as_array_mut().expect("routes").push(json!({
        "id": "site", "tenant": "t", "listeners": ["web"], "hosts": ["site.test"],
        "action": {"type": "static", "root": root}
    }));
    d
}

async fn page(addr: SocketAddr, path: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .expect("send");
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.expect("read");
    String::from_utf8_lossy(&out).into_owned()
}

async fn push(api: &GatewayApi, d: &Value) -> ployrix_gateway_admin::gateway::Answer {
    api.call(
        http::Method::PUT,
        "/config",
        Some(d.to_string().into_bytes()),
    )
    .await
    .expect("put")
}

#[actix_web::test]
async fn releases_reach_nodes_only_with_their_verified_content() {
    let sites_dir = real_tmp("panel-sites");
    let sites = Arc::new(ployrix_gateway_admin::sites::Sites::open(&sites_dir).expect("sites"));
    let env = start_full("127.0.0.1", |p| p.sites = Some(sites.clone())).await;
    let (mut b, _, _) = owner(&env).await;

    // Releases carry a content digest (listed) and a manifest on disk.
    let r1 = release(
        &sites,
        &[
            ("index.html", b"<h1>one</h1>"),
            ("assets/ünï code.css", b"body{}"),
        ],
    )
    .await;
    assert!(r1.content_digest.starts_with("sha256:"), "{r1:?}");
    let (_, list) = b.get("/api/v1/sites").await;
    assert_eq!(
        list["sites"][0]["releases"][0]["content_digest"], r1.content_digest,
        "{list}"
    );
    let manifest = std::fs::read_to_string(
        sites_dir
            .join("blog/releases")
            .join(format!("{}.files", r1.id)),
    )
    .expect("manifest");
    assert!(
        manifest.ends_with(" 6 assets/ünï code.css\n")
            || manifest.contains(" 6 assets/ünï code.css\n"),
        "{manifest}"
    );

    // A node whose content folder is elsewhere: the panel refuses to push
    // there and the node keeps its version.
    let node_dir = real_tmp("node-content");
    let (gw_n, addr_n, token_n) = content_node("content-node", &node_dir).await;
    assert!(
        env.state
            .store
            .put_node(
                "edge",
                &addr_n.to_string(),
                token_n.to_str().expect("utf-8")
            )
            .await
            .expect("node")
    );
    let before = gw_n.status().await.generation;
    let (_, cur) = b.get("/api/v1/config").await;
    let root1 = sites_dir.join("blog/releases").join(&r1.id);
    let (s, v) = b
        .put(
            "/api/v1/config",
            json!({"document": with_root("one.test", &root1), "base": cur["version"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "the primary reads the sites folder: {v}");
    let (_, steps) = b.post("/api/v1/nodes/sync", json!({})).await;
    let step = &steps["steps"][0];
    assert_eq!(step["outcome"], "failed", "{steps}");
    let why = step["error"].as_str().unwrap_or_default();
    assert!(
        why.starts_with("content: ")
            && why.contains("--content-dir")
            && why.contains(&*sites_dir.to_string_lossy()),
        "{why}"
    );
    assert_eq!(
        gw_n.status().await.generation,
        before,
        "the node kept its version"
    );
    let (_, n) = b.get("/api/v1/nodes").await;
    let c = &n["nodes"][0]["content"];
    assert_eq!((&c["needed"], &c["present"]), (&json!(1), &json!(0)), "{n}");
    assert!(
        c["problem"]
            .as_str()
            .is_some_and(|p| p.contains("not the panel's sites folder")),
        "{n}"
    );
    assert_eq!(n["nodes"][0]["in_sync"], false, "{n}");

    // On the node itself: a document naming an uncommitted release in its
    // content folder is refused, the previous one stays.
    let api =
        ployrix_gateway_admin::gateway::GatewayApi::new(addr_n, token_n.clone()).expect("api");
    let node_root1 = node_dir.join("blog/releases").join(&r1.id);
    let a = push(&api, &with_root("one.test", &node_root1)).await;
    assert_eq!(a.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", a.text());
    assert!(
        a.text().contains("not a release committed on this node"),
        "{}",
        a.text()
    );
    assert_eq!(gw_n.status().await.generation, before);

    // The panel copies the release (manifest, files, commit); the node
    // lists it with the panel's digest and then takes the document.
    ployrix_gateway_admin::nodes::send_release(&sites, &api, "blog", &r1.id)
        .await
        .expect("send");
    let listed = api.get("/content").await.expect("list").json();
    assert_eq!(
        listed["releases"],
        json!([{"site": "blog", "release": r1.id, "digest": r1.content_digest}]),
        "{listed}"
    );
    let a = push(&api, &with_root("one.test", &node_root1)).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
    let web = gw_n.listener_addr("web").await.expect("listener");
    assert!(page(web, "/").await.contains("<h1>one</h1>"));
    assert!(
        page(web, "/assets/%C3%BCn%C3%AF%20code.css")
            .await
            .contains("body{}")
    );
    // Sending again changes nothing (already committed with this digest).
    ployrix_gateway_admin::nodes::send_release(&sites, &api, "blog", &r1.id)
        .await
        .expect("idempotent");

    // A second release; switching to it and rolling back to the first
    // both need only what the node holds.
    let r2 = release(&sites, &[("index.html", b"<h1>two</h1>")]).await;
    let node_root2 = node_dir.join("blog/releases").join(&r2.id);
    assert_eq!(
        push(&api, &with_root("two.test", &node_root2)).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    ployrix_gateway_admin::nodes::send_release(&sites, &api, "blog", &r2.id)
        .await
        .expect("send two");
    assert_eq!(
        push(&api, &with_root("two.test", &node_root2)).await.status,
        StatusCode::OK
    );
    assert!(page(web, "/").await.contains("<h1>two</h1>"));
    assert_eq!(
        push(&api, &with_root("one.test", &node_root1)).await.status,
        StatusCode::OK
    );
    assert!(page(web, "/").await.contains("<h1>one</h1>"), "rolled back");

    // A served release is never deleted on the node; an unused one is.
    let a = api
        .call(
            http::Method::DELETE,
            &format!("/content/blog/{}", r1.id),
            None,
        )
        .await
        .expect("delete");
    assert_eq!(a.status, StatusCode::CONFLICT, "{}", a.text());
    let a = api
        .call(
            http::Method::DELETE,
            &format!("/content/blog/{}", r2.id),
            None,
        )
        .await
        .expect("delete");
    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
    assert!(!node_root2.exists());

    // Wrong digests and wrong bytes are refused.
    let m = sites.manifest("blog", &r2.id).await.expect("manifest");
    let a = api
        .call_with(
            http::Method::PUT,
            &format!("/content/blog/{}", r2.id),
            Some(m.text.clone()),
            &[("x-content-digest", "sha256:00".into())],
        )
        .await
        .expect("stage");
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.text());
    let a = api
        .call_with(
            http::Method::PUT,
            &format!("/content/blog/{}", r2.id),
            Some(m.text.clone()),
            &[("x-content-digest", m.digest.clone())],
        )
        .await
        .expect("stage");
    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
    let a = api
        .call(
            http::Method::PUT,
            &format!("/content/blog/{}/files/index.html", r2.id),
            Some(b"<h1>tw0</h1>".to_vec()),
        )
        .await
        .expect("file");
    assert_eq!(a.status, StatusCode::BAD_REQUEST, "{}", a.text());
    assert!(a.text().contains("SHA-256"), "{}", a.text());
    let a = api
        .call(
            http::Method::POST,
            &format!("/content/blog/{}/commit", r2.id),
            None,
        )
        .await
        .expect("commit");
    assert_eq!(a.status, StatusCode::CONFLICT, "{}", a.text());
    assert!(a.text().contains("missing"), "{}", a.text());
    for bad in ["../x", ".env", "a/../../b"] {
        let a = api
            .call(
                http::Method::PUT,
                &format!("/content/blog/{}/files/{bad}", r2.id),
                Some(b"x".to_vec()),
            )
            .await
            .expect("file");
        assert!(a.status.is_client_error(), "{bad}: {}", a.text());
    }

    // Deleting a release in the panel removes unused copies from nodes it
    // can reach with the same folder (none here) and is audited.
    let (s, _, _) = b
        .call(
            Method::DELETE,
            &format!("/api/v1/sites/blog/releases/{}", r2.id),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
}

#[actix_web::test]
async fn a_node_sharing_the_sites_folder_takes_releases_once_stamped() {
    // A gateway on the panel's host may use the sites folder itself as its
    // content folder: releases are committed there by their stamp.
    let sites_dir = real_tmp("shared-sites");
    let sites = Arc::new(ployrix_gateway_admin::sites::Sites::open(&sites_dir).expect("sites"));
    let env = start_full("127.0.0.1", |p| p.sites = Some(sites.clone())).await;
    let (mut b, _, _) = owner(&env).await;
    let r = release(&sites, &[("index.html", b"<h1>shared</h1>")]).await;
    // A release from before manifests: no stamp, no manifest.
    for ext in ["files", "digest"] {
        std::fs::remove_file(
            sites_dir
                .join("blog/releases")
                .join(format!("{}.{ext}", r.id)),
        )
        .expect("rm");
    }
    let (gw_n, addr_n, token_n) = content_node("shared-node", &sites_dir).await;
    let api =
        ployrix_gateway_admin::gateway::GatewayApi::new(addr_n, token_n.clone()).expect("api");
    let root = sites_dir.join("blog/releases").join(&r.id);
    assert_eq!(
        push(&api, &with_root("s.test", &root)).await.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "an unstamped release is not activated"
    );
    assert!(
        env.state
            .store
            .put_node(
                "same-host",
                &addr_n.to_string(),
                token_n.to_str().expect("utf-8")
            )
            .await
            .expect("node")
    );
    // The rollout makes the manifest (and stamp) first, then the node
    // takes the version without any upload.
    let (_, cur) = b.get("/api/v1/config").await;
    let (s, v) = b
        .put(
            "/api/v1/config",
            json!({"document": with_root("s.test", &root), "base": cur["version"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, n) = b.get("/api/v1/nodes").await;
    assert_eq!(n["nodes"][0]["in_sync"], true, "{n}");
    assert_eq!(
        (
            &n["nodes"][0]["content"]["needed"],
            &n["nodes"][0]["content"]["present"]
        ),
        (&json!(1), &json!(1)),
        "{n}"
    );
    let web = gw_n.listener_addr("web").await.expect("listener");
    assert!(page(web, "/").await.contains("<h1>shared</h1>"));
    let (_, list) = b.get("/api/v1/sites").await;
    assert!(
        list["sites"][0]["releases"][0]["content_digest"]
            .as_str()
            .is_some_and(|d| d.starts_with("sha256:")),
        "the digest is recorded once made: {list}"
    );
    // The node's status names its content folder.
    assert_eq!(
        gw_n.status().await.content_dir.as_deref(),
        Some(sites_dir.as_path())
    );
}

/// What a node that was taken over answers.
#[derive(Default)]
struct Hostile {
    status: String,
    content: String,
    staged: String,
    /// Requests for each path.
    asked: std::sync::Mutex<std::collections::BTreeMap<String, usize>>,
    /// Files are never taken.
    stuck: bool,
    /// How long it takes for a configuration.
    slow: std::time::Duration,
    /// Releases the node says it has.
    holds: std::sync::Mutex<Vec<Value>>,
    /// The revision it was given last.
    runs: std::sync::Mutex<Value>,
}

async fn hostile(h: Arc<Hostile>) -> (SocketAddr, PathBuf) {
    use http_body_util::BodyExt as _;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let h = h.clone();
            let answer =
                hyper::service::service_fn(move |r: http::Request<hyper::body::Incoming>| {
                    let h = h.clone();
                    async move {
                        let path = r.uri().path().to_owned();
                        let staging = r.method() == http::Method::PUT;
                        let sent = r.into_body().collect().await;
                        if path == "/config" {
                            tokio::time::sleep(h.slow).await;
                        }
                        if path == "/config"
                            && let Ok(sent) = sent
                            && let Ok(d) = serde_json::from_slice::<Value>(&sent.to_bytes())
                        {
                            *h.runs.lock().expect("lock") = d["revision"].clone();
                        }
                        if h.stuck && path.contains("/files/") {
                            std::future::pending::<()>().await;
                        }
                        let body = match path.as_str() {
                            "/status" if h.runs.lock().expect("lock").is_null() => h.status.clone(),
                            "/status" => {
                                let mut s: Value = serde_json::from_str(&h.status).expect("json");
                                s["revision"] = h.runs.lock().expect("lock").clone();
                                s.to_string()
                            }
                            "/content" if !h.content.is_empty() => h.content.clone(),
                            "/content" => {
                                json!({"releases": *h.holds.lock().expect("lock")}).to_string()
                            }
                            p if staging && !p.contains("/files/") => h.staged.clone(),
                            _ => "{}".to_owned(),
                        };
                        *h.asked.lock().expect("lock").entry(path).or_default() += 1;
                        Ok::<_, std::convert::Infallible>(http::Response::new(
                            http_body_util::Full::new(bytes::Bytes::from(body)),
                        ))
                    }
                });
            tokio::spawn(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(s), answer),
            );
        }
    });
    let token = tmpdir("hostile-token").join("token");
    std::fs::write(&token, GW_TOKEN).expect("token");
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    (addr, token)
}

/// A node asks for every file a thousand times, never has what it was sent,
/// and answers with whatever takes most memory: the panel sends each file
/// once, says so, and goes on.
#[actix_web::test]
async fn a_node_that_was_taken_over_cannot_hold_up_the_panel() {
    let sites_dir = real_tmp("hostile-sites");
    let sites = Arc::new(ployrix_gateway_admin::sites::Sites::open(&sites_dir).expect("sites"));
    let env = start_full("127.0.0.1", |p| p.sites = Some(sites.clone())).await;
    let (mut b, _, _) = owner(&env).await;
    let r = release(&sites, &[("index.html", b"<h1>one</h1>"), ("b.css", b"b")]).await;
    let mut needed = vec!["index.html"; 1_000];
    needed.extend(["b.css", "../../etc/passwd", "no-such-file"]);
    let status = |extra: &str| {
        format!(
            "{{\"generation\": 1, \"node_id\": \"a\\u001b[2J{}\", \"content_dir\": {}{extra}}}",
            "x".repeat(5_000),
            json!(sites_dir)
        )
    };
    // Trees of these would take gigabytes.
    let tree = format!(", \"upstreams\": [{}1]", "{\"\":0},".repeat(2_000_000));
    let h = Arc::new(Hostile {
        status: status(&tree),
        content: "{\"releases\": []}".into(),
        staged: json!({"committed": false, "needed": needed}).to_string(),
        ..Hostile::default()
    });
    let (addr, token) = hostile(h.clone()).await;
    let put = |name: &'static str, addr: SocketAddr, token: PathBuf| {
        let store = env.state.clone();
        async move {
            let token = token.to_str().expect("utf-8");
            assert!(
                store
                    .store
                    .put_node(name, &addr.to_string(), token)
                    .await
                    .expect("node")
            );
        }
    };
    put("evil", addr, token).await;
    let (_, cur) = b.get("/api/v1/config").await;
    let root = sites_dir.join("blog/releases").join(&r.id);
    let sent = json!({"document": with_root("one.test", &root), "base": cur["version"]});
    let (s, v) = b.put("/api/v1/config", sent).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let asked = |what: &str| {
        let all = h.asked.lock().expect("lock");
        let of = all.iter().filter(|(p, _)| p.contains(what));
        of.map(|(_, n)| n).sum::<usize>()
    };
    assert_eq!(asked("/files/"), 2, "each file once");
    let (_, steps) = b.post("/api/v1/nodes/sync", json!({})).await;
    let why = steps["steps"][0]["error"].as_str().unwrap_or_default();
    assert!(why.contains("the node has it not"), "{steps}");
    let (_, n) = b.get("/api/v1/nodes").await;
    let id = n["nodes"][0]["node_id"].as_str().unwrap_or_default();
    assert!(id.starts_with("a[2Jxx") && id.len() == 300, "{id}");
    assert_eq!(n["nodes"][0]["in_sync"], false, "{n}");

    // An answer longer than any node has.
    let long = Arc::new(Hostile {
        status: format!("{{\"revision\": \"{}\"}}", "x".repeat(33 << 20)),
        ..Hostile::default()
    });
    let (addr, token) = hostile(long).await;
    let api = ployrix_gateway_admin::nodes::local_api(&ployrix_gateway_admin::nodes::Node {
        address: addr.to_string(),
        token_file: token.display().to_string(),
        ..env.state.store.nodes().await.expect("nodes").remove(0)
    });
    let e = api
        .expect("api")
        .get("/status")
        .await
        .expect_err("too long");
    assert!(e.contains("length limit"), "{e}");
}

/// A node that takes a version slowly, says that it runs it and forgets it:
/// the rounds that repair drift ask it less often the longer it takes, and
/// nodes that run the version do not keep a change of it waiting at all.
#[actix_web::test]
async fn a_node_that_forgets_its_version_is_asked_less_often() {
    use ployrix_gateway_admin::nodes;
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let (_, cur) = b.get("/api/v1/config").await;
    let sent = json!({"document": doc("one.test"), "base": cur["version"]});
    let (s, v) = b.put("/api/v1/config", sent).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let h = Arc::new(Hostile {
        status: json!({"generation": 1}).to_string(),
        slow: std::time::Duration::from_secs(1),
        ..Hostile::default()
    });
    let (addr, token) = hostile(h.clone()).await;
    let store = &env.state.store;
    let (addr, token) = (addr.to_string(), token.display().to_string());
    assert!(
        store
            .put_node("forgets", &addr, &token)
            .await
            .expect("node")
    );
    let round = async |scheduled| {
        let steps = nodes::reconcile_with(store, "test", scheduled).await;
        let steps = steps.expect("steps").into_iter();
        steps.map(|s| s.outcome).collect::<Vec<_>>()
    };
    let sent = || h.asked.lock().expect("lock").get("/config").copied();
    assert_eq!(round(true).await, ["applied"]);
    let forget = || *h.runs.lock().expect("lock") = Value::Null;
    for _ in 0..3 {
        forget();
        assert!(round(true).await.is_empty(), "it had its share");
    }
    assert_eq!(sent(), Some(1));
    let state = nodes::states(store).await.expect("states").remove(0);
    assert!(!state.in_sync && state.warnings.is_empty(), "{state:?}");
    // Somebody who asks for it has it tried.
    assert_eq!(round(false).await, ["applied"]);
    assert_eq!(sent(), Some(2));

    // One that runs it: looked at while a change goes on.
    let (_, addr, token) = content_node("runs-it", &real_tmp("runs-it-sites")).await;
    let token = token.to_str().expect("utf-8");
    assert!(
        store
            .put_node("runs-it", &addr.to_string(), token)
            .await
            .expect("node")
    );
    assert_eq!(round(false).await, ["in_sync", "applied"]);
    let change = store.lock_apply().await;
    let looked = tokio::time::timeout(std::time::Duration::from_secs(5), round(true)).await;
    assert!(looked.expect("does not wait").is_empty());
    drop(change);
}

/// Nodes that fail do not keep the ones after them from their turn in the
/// rounds that repair drift; a rollout somebody waits for stops at the first.
#[actix_web::test]
async fn nodes_that_fail_keep_no_other_from_its_turn() {
    use ployrix_gateway_admin::nodes;
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let (_, cur) = b.get("/api/v1/config").await;
    let sent = json!({"document": doc("one.test"), "base": cur["version"]});
    let (s, v) = b.put("/api/v1/config", sent).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let store = &env.state.store;
    let (_, addr, token) = content_node("z-well", &real_tmp("turn-sites")).await;
    let token = token.to_str().expect("utf-8");
    let nobody = std::net::TcpListener::bind("127.0.0.1:0").expect("port");
    let nobody = nobody.local_addr().expect("addr").port();
    for (name, addr) in [
        ("a-dead", format!("127.0.0.1:{nobody}")),
        ("b-dead", format!("127.0.0.1:{nobody}")),
        ("z-well", addr.to_string()),
    ] {
        assert!(store.put_node(name, &addr, token).await.expect("node"));
    }
    let round = async |scheduled| {
        let steps = nodes::reconcile_with(store, "test", scheduled).await;
        let steps = steps.expect("steps").into_iter();
        steps.map(|s| s.outcome).collect::<Vec<_>>()
    };
    assert_eq!(round(false).await, ["failed", "not_tried", "not_tried"]);
    let steps = round(true).await;
    assert_eq!(steps.last().copied(), Some("applied"), "{steps:?}");
}

/// A node that takes files and never answers: the change of the
/// configuration ends, the other nodes get it, and going back to a version
/// whose release the node has is not kept waiting by the one on its way.
#[actix_web::test]
async fn a_node_that_never_takes_its_files_holds_up_nobody() {
    use ployrix_gateway_admin::nodes;
    let sites_dir = real_tmp("stuck-sites");
    let sites = Arc::new(ployrix_gateway_admin::sites::Sites::open(&sites_dir).expect("sites"));
    let env = start_full("127.0.0.1", |p| p.sites = Some(sites.clone())).await;
    let (mut b, _, _) = owner(&env).await;
    let old = release(&sites, &[("index.html", b"<h1>old</h1>")]).await;
    let new = release(&sites, &[("index.html", b"<h1>new</h1>")]).await;
    let h = Arc::new(Hostile {
        status: json!({"generation": 1, "content_dir": sites_dir}).to_string(),
        staged: json!({"needed": ["index.html"]}).to_string(),
        stuck: true,
        holds: vec![json!({"site": "blog", "release": old.id, "digest": old.content_digest})]
            .into(),
        ..Hostile::default()
    });
    let (addr, token) = hostile(h.clone()).await;
    let token = token.to_str().expect("utf-8");
    let store = &env.state.store;
    let add = async |name: &str| {
        let added = store.put_node(name, &addr.to_string(), token).await;
        assert!(added.expect("node"));
    };
    add("a-stuck").await;
    let (gw_n, addr_n, token_n) = content_node("beside-stuck", &sites_dir).await;
    let (addr_n, token_n) = (addr_n.to_string(), token_n.display().to_string());
    assert!(
        store
            .put_node("b-well", &addr_n, &token_n)
            .await
            .expect("node")
    );
    let root =
        |r: &ployrix_gateway_admin::sites::Release| sites_dir.join("blog/releases").join(&r.id);
    let mut apply = async |r| {
        let (_, cur) = b.get("/api/v1/config").await;
        let d = with_root("one.test", &root(r));
        let sent = json!({"document": d, "base": cur["version"]});
        let started = std::time::Instant::now();
        let (s, v) = b.put("/api/v1/config", sent).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let (_, n) = b.get("/api/v1/nodes").await;
        let took = started.elapsed();
        assert_eq!(n["nodes"][1]["in_sync"], true, "the node after it: {n}");
        (took, n["nodes"][0].clone())
    };
    let (took, stuck) = apply(&new).await;
    assert_eq!(stuck["in_sync"], false, "{stuck}");
    assert_eq!(stuck["warnings"], json!([]), "it did not fail: {stuck}");
    let most = nodes::STEP_WITHIN + std::time::Duration::from_secs(5);
    assert!(took < most, "{took:?}");
    let served = gw_n.status().await.revision;
    assert!(served.is_some());

    let asked = |what: &str| {
        let all = h.asked.lock().expect("lock");
        let of = all.iter().filter(|(p, _)| p.contains(what));
        of.map(|(_, n)| n).sum::<usize>()
    };
    let staged =
        |r: &ployrix_gateway_admin::sites::Release| asked(&format!("/content/blog/{}", r.id));
    // The sender between rollouts takes over; nothing failed. (More than one
    // may have been counted before: a rollout tries a lost connection again.)
    let before = staged(&new);
    let background = tokio::spawn({
        let state = env.state.clone();
        async move { nodes::schedule(&state.store).await }
    });
    let eventually = async |what: &str, done: &dyn Fn() -> bool| {
        for _ in 0..600 {
            if done() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("not in a minute: {what}");
    };
    eventually("sent in the background", &|| staged(&new) > before).await;
    let step = async || {
        let steps = nodes::reconcile_with(store, "test", false)
            .await
            .expect("steps");
        (steps[0].outcome, steps[0].error.clone().unwrap_or_default())
    };
    let (outcome, why) = step().await;
    assert_eq!(outcome, "waiting", "{why}");
    assert!(why.contains("on their way"), "{why}");

    // Back to the release it has: at once, though the other is on its way.
    let (took, stuck) = apply(&old).await;
    assert!(took < std::time::Duration::from_secs(5), "{took:?}");
    assert_eq!(stuck["in_sync"], true, "{stuck}");

    // Another machine under the same name is not the one files go to.
    apply(&new).await;
    let under_way = async || step().await.1.contains("on their way");
    for _ in 0..3 {
        if under_way().await {
            break;
        }
    }
    assert!(under_way().await);
    assert!(store.delete_node("a-stuck").await.expect("deleted"));
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    add("a-stuck").await;
    let before = staged(&new);
    let started = tokio::time::timeout(std::time::Duration::from_secs(2), step()).await;
    assert!(started.is_err(), "taken for the other: {started:?}");
    assert!(staged(&new) > before);
    background.abort();
}
