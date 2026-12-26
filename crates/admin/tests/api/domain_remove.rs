//! The way back from `domain add`: one command takes a site away, and
//! nothing that `domain add` did not make.

use super::cli_e2e::token;
use super::rollout_e2e::named;
use super::traffic_e2e::cli;
use super::*;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

async fn running(b: &mut Browser) -> Value {
    let (s, v) = b.get("/api/v1/config").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["document"].clone()
}

fn ids<'a>(doc: &'a Value, list: &str) -> Vec<&'a str> {
    let all = doc[list].as_array().into_iter().flatten();
    all.filter_map(|x| x["id"].as_str()).collect()
}

#[actix_web::test]
async fn a_site_goes_with_all_that_was_made_for_it() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("domain-remove");
    let scopes = ["read", "config_write", "settings"];
    let t = token(&mut b, &dir, "all", &scopes).await;
    let before = running(&mut b).await;
    let add = |name: &'static str| {
        let target = ["--no-https", "--target", "127.0.0.1:9"];
        [&["domain", "add", name][..], &target[..]].concat()
    };
    for name in ["shop.example", "blog.example"] {
        let (code, out) = cli(&env, &t, &add(name)).await;
        assert_eq!(code, Some(0), "{out}");
    }
    let both = running(&mut b).await;
    assert_eq!(ids(&both, "routes").len(), 5, "{both}");
    let remove = ["domain", "remove", "shop.example"];

    // Nobody can be asked here, and nothing is taken for a yes.
    let (code, out) = cli(&env, &t, &remove).await;
    assert_eq!(code, Some(2), "{out}");
    assert!(out.contains("--yes") && out.contains("--dry-run"), "{out}");
    // A look says what goes, and takes nothing.
    let (code, out) = cli(&env, &t, &[&remove[..], &["--dry-run"]].concat()).await;
    assert_eq!(code, Some(0), "{out}");
    for goes in [
        "route domain-shop-example goes (shop.example → 127.0.0.1:9)",
        "route domain-shop-example-alias goes (www.shop.example → http://shop.example/…)",
        "upstream domain-shop-example goes",
        "nothing applied",
    ] {
        assert!(out.contains(goes), "{goes}: {out}");
    }
    let (code, out) = cli(&env, &t, &[&remove[..], &["--dry-run", "--json"]].concat()).await;
    assert_eq!(code, Some(0), "{out}");
    let v: Value = serde_json::from_str(&out).expect("json");
    assert!(v["notes"].to_string().contains("domain-shop-example"));
    assert_eq!(v["changes"].as_array().map(Vec::len), Some(3), "{v}");
    assert_eq!(running(&mut b).await, both);

    // Its other name is no site of its own.
    let (code, out) = cli(&env, &t, &["domain", "remove", "www.shop.example", "--yes"]).await;
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("`ployrix-gateway domain remove shop.example`"),
        "{out}"
    );
    // One that nobody made, and one that somebody else did.
    let (code, out) = cli(&env, &t, &["domain", "remove", "nobody.example", "--yes"]).await;
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("no route has nobody.example"), "{out}");
    let host = before["routes"][0]["hosts"][0].as_str().expect("host");
    let (code, out) = cli(&env, &t, &["domain", "remove", host, "--yes"]).await;
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("route r") && out.contains("did not"), "{out}");
    assert_eq!(running(&mut b).await, both);

    // The other site stays as it is, and the way back is named.
    let version = b.get("/api/v1/config").await.1["version"].clone();
    let (code, out) = cli(&env, &t, &[&remove[..], &["--yes"]].concat()).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("applied 3 change(s)"), "{out}");
    let back = format!("`ployrix-gateway config rollback {version} --yes`");
    assert!(out.contains(&back), "{back}: {out}");
    let left = running(&mut b).await;
    assert_eq!(
        ids(&left, "routes"),
        ["r", "domain-blog-example", "domain-blog-example-alias"]
    );
    assert_eq!(ids(&left, "upstreams"), ["u", "domain-blog-example"]);
    let (_, audit) = b.get("/api/v1/audit").await;
    assert!(audit.to_string().contains("domain shop.example removed"));

    let last = ["domain", "remove", "blog.example", "--yes"];
    let (code, out) = cli(&env, &t, &last).await;
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(running(&mut b).await, before);
}

/// The first line and the body of an answer.
async fn page(env: &Env, host: &str) -> String {
    let addr = env.gw.listener_addr("web").await.expect("listener");
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let ask = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    s.write_all(ask.as_bytes()).await.expect("send");
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.expect("read");
    let out = String::from_utf8_lossy(&out);
    let body = out.split_once("\r\n\r\n").map_or("", |(_, body)| body);
    format!("{} {body}", out.lines().next().unwrap_or_default())
}

/// A name without a route of its own is the wildcard's. What was closed to
/// most visitors is open there, and whoever took the site away would think it
/// gone: the command says so before all else.
#[actix_web::test]
async fn the_route_that_answers_for_the_name_then_comes_first() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("domain-remove-wide");
    let t = token(&mut b, &dir, "all", &["read", "config_write", "settings"]).await;
    let put = async |b: &mut Browser, doc: Value| {
        let base = b.get("/api/v1/config").await.1["version"].clone();
        let (s, v) = b
            .put("/api/v1/config", json!({"document": doc, "base": base}))
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    };
    let mut doc = running(&mut b).await;
    let app = named("the application").await;
    doc["upstreams"][0]["targets"] = json!([{"address": app.to_string()}]);
    doc["routes"][0]["hosts"] = json!(["*.example.net"]);
    put(&mut b, doc).await;
    let name = "intern.example.net";
    let add = ["domain", "add", name, "--upstream", "u", "--no-https"];
    let (code, out) = cli(&env, &t, &add).await;
    assert_eq!(code, Some(0), "{out}");
    let mut doc = running(&mut b).await;
    assert_eq!(doc["routes"][1]["hosts"], json!([name]), "{doc}");
    doc["routes"][1]["middlewares"]["ip_allowlist"] = json!(["10.0.0.0/8"]);
    put(&mut b, doc).await;
    assert!(page(&env, name).await.starts_with("HTTP/1.1 403"));

    let said = format!(
        "{name} can still be visited, and without what the site asked of visitors (ip_allowlist): route r answers for it from now on (*.example.net → upstream u)"
    );
    for how in ["--dry-run", "--yes"] {
        let (code, out) = cli(&env, &t, &["domain", "remove", name, how]).await;
        assert_eq!(code, Some(0), "{out}");
        assert_eq!(out.lines().next(), Some(&*said), "{how}: {out}");
    }
    let now = page(&env, name).await;
    assert_eq!(now, "HTTP/1.1 200 OK the application");
}
