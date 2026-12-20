//! Docker discovery and the label builder through the management API.

use super::*;
use ployrix_gateway::docker::labels::{Container, Verdict, read};

#[actix_web::test]
async fn the_label_builder_writes_labels_the_gateway_reads_back() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let cases = [
        json!({"hosts": ["shop.example", "www.shop.example"], "port": 8080, "compress": true, "cache": "wordpress"}),
        json!({"hosts": ["api.example.com"], "path": "/v1", "strip_path": true, "tls": "acme", "network": "back_end"}),
        json!({"hosts": ["*.internal.example"], "tls": "off", "cache": "static"}),
        json!({"hosts": ["files.example"], "tls": "file"}),
    ];
    for c in cases {
        let (s, v) = b.post("/api/v1/containers/labels", c.clone()).await;
        assert_eq!(s, StatusCode::OK, "{c} -> {v}");
        let labels: std::collections::BTreeMap<String, String> =
            serde_json::from_value(v["labels"].clone()).expect("labels");
        let container = Container {
            id: "abcdef012345".into(),
            name: "x".into(),
            labels,
            ..Container::default()
        };
        match read(&container) {
            Verdict::Site(site) => {
                let want: Vec<String> = c["hosts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|h| h.as_str().unwrap().to_owned())
                    .collect();
                assert_eq!(site.hosts, want, "{c}");
                assert_eq!(
                    site.port,
                    c["port"].as_u64().map(|p| u16::try_from(p).unwrap())
                );
                assert_eq!(site.compress, c["compress"] == true);
            }
            Verdict::Bad(e) => panic!("the gateway refuses {c}: {e}"),
            Verdict::Ignored => panic!("ignored: {c}"),
        }
        assert!(v["compose"].as_str().unwrap().starts_with("labels:"), "{v}");
    }
    let (s, v) = b
        .post("/api/v1/containers/labels", json!({"hosts": ["bad host"]}))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
}

#[actix_web::test]
async fn without_the_docker_provider_discovery_says_so() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let (s, v) = b.get("/api/v1/containers").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v, json!({"enabled": false, "containers": []}));
}

#[actix_web::test]
async fn the_folder_picker_lists_names_under_allow_listed_roots_only() {
    let www = tmpdir("browse-www");
    std::fs::create_dir_all(www.join("shop/public")).unwrap();
    std::fs::write(www.join("shop/.env"), "DB_PASSWORD=x").unwrap();
    std::fs::write(www.join("shop/index.php"), "<?php").unwrap();
    std::os::unix::fs::symlink("/etc", www.join("etc")).unwrap();
    let root = ployrix_gateway_admin::browse::root(&www).expect("root");
    let env = start_full("127.0.0.1", |p| p.browse_roots = vec![root.clone()]).await;
    let (mut b, _, _) = owner(&env).await;
    let (s, v) = b.get("/api/v1/browse/roots").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["roots"][0]["path"], root.display().to_string());
    let (s, v) = b.get("/api/v1/browse?root=0&path=shop").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let names: Vec<&str> = v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["public", "index.php"]);
    assert_eq!(v["omitted"], 1, ".env is never listed");
    assert!(v["absolute"].as_str().unwrap().ends_with("/shop"));
    for (path, code) in [
        ("etc", StatusCode::BAD_REQUEST),
        ("..", StatusCode::BAD_REQUEST),
        ("shop/.env", StatusCode::BAD_REQUEST),
        ("nothing", StatusCode::NOT_FOUND),
    ] {
        let (s, v) = b.get(&format!("/api/v1/browse?root=0&path={path}")).await;
        assert_eq!(s, code, "{path}: {v}");
        assert!(!v.to_string().contains("DB_PASSWORD"));
    }
    // A read-only token may not list folders.
    let (s, v) = b
        .post(
            "/api/v1/tokens",
            json!({"name": "ro", "scopes": ["read"], "days": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let mut t = Browser::new(env.addr);
    t.bearer = v["token"].as_str().map(str::to_owned);
    let (s, _) = t.get("/api/v1/browse?root=0").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[actix_web::test]
async fn without_roots_nothing_is_browsed() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let (s, v) = b.get("/api/v1/browse?root=0").await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    assert!(v.to_string().contains("--browse-root"));
}
