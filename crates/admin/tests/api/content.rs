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
