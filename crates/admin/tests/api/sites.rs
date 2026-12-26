//! Static sites uploaded in the panel: releases unpacked confined, served
//! through a real gateway by pointing a static route at them, switched and
//! rolled back as configuration versions, and never deleted or run while
//! served.

use super::*;
use ployrix_gateway_admin::rbac::Role;
use std::io::Write as _;

impl Browser {
    /// Sends `bytes` as the raw request body.
    async fn upload(&mut self, path: &str, bytes: Vec<u8>) -> (StatusCode, Value) {
        let tcp = tokio::net::TcpStream::connect(self.addr)
            .await
            .expect("connect");
        let (mut send, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp))
                .await
                .expect("handshake");
        tokio::spawn(conn);
        let mut req = http::Request::builder()
            .method(Method::POST)
            .uri(path)
            .header("host", self.addr.to_string())
            .header("content-type", "application/octet-stream");
        if let Some(c) = &self.cookie {
            req = req.header("cookie", c);
        }
        if let Some(t) = &self.csrf {
            req = req.header("x-csrf-token", t);
        }
        let resp = send
            .send_request(req.body(Full::new(Bytes::from(bytes))).expect("req"))
            .await
            .expect("send");
        let status = resp.status();
        let body = resp.into_body().collect().await.expect("body").to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }
}

fn tar_gz(files: &[(&str, &[u8])], extra: &[(&str, u8)]) -> Vec<u8> {
    let mut v = Vec::new();
    let mut entry = |name: &str, kind: u8, data: &[u8]| {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..107].copy_from_slice(b"0000755");
        h[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
        h[156] = kind;
        h[257..263].copy_from_slice(b"ustar\0");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
        h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        v.extend_from_slice(&h);
        v.extend_from_slice(data);
        v.resize(v.len().div_ceil(512) * 512, 0);
    };
    for (n, d) in files {
        entry(n, b'0', d);
    }
    for (n, k) in extra {
        entry(n, *k, b"");
    }
    v.extend_from_slice(&[0u8; 1024]);
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(&v).expect("gz");
    e.finish().expect("gz")
}

async fn page(addr: SocketAddr, host: &str, path: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .expect("send");
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.expect("read");
    String::from_utf8_lossy(&out).into_owned()
}

fn with_site(root: &str) -> Value {
    let mut d = doc("a.test");
    d["routes"].as_array_mut().expect("routes").push(
        json!({"id": "site", "tenant": "t", "listeners": ["web"], "hosts": ["site.test"],
                     "action": {"type": "static", "root": root}}),
    );
    d
}

async fn apply(b: &mut Browser, d: Value) -> (StatusCode, Value) {
    let (_, cur) = b.get("/api/v1/config").await;
    b.put(
        "/api/v1/config",
        json!({"document": d, "base": cur["version"], "note": "site"}),
    )
    .await
}

#[actix_web::test]
async fn uploaded_releases_are_served_switched_rolled_back_and_protected() {
    let dir = tmpdir("sites");
    let sites = Arc::new(
        ployrix_gateway_admin::sites::Sites::open(&std::fs::canonicalize(&dir).expect("dir"))
            .expect("sites"),
    );
    let env = start_full("127.0.0.1", |p| p.sites = Some(sites.clone())).await;
    let (mut o, _, _) = owner(&env).await;
    let mut op = member(&env, "op@example.com", Role::Operator).await;
    op.me().await;
    let mut viewer = member(&env, "viewer@example.com", Role::Viewer).await;
    viewer.me().await;

    let v1 = tar_gz(
        &[
            ("dist/index.html", b"<h1>one</h1>"),
            ("dist/.env", b"SECRET"),
        ],
        &[],
    );
    let (s, _) = viewer
        .upload("/api/v1/sites/blog/releases", v1.clone())
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "a viewer cannot upload");
    let (s, r1) = op.upload("/api/v1/sites/blog/releases", v1).await;
    assert_eq!(s, StatusCode::CREATED, "{r1}");
    assert_eq!(
        (r1["files"].as_u64(), r1["skipped"].as_u64()),
        (Some(1), Some(1)),
        "{r1}"
    );
    let root1 = r1["root"].as_str().expect("root").to_owned();

    // An operator (not an owner) may point a route at the release.
    let (s, v) = apply(&mut op, with_site(&root1)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let web = env.gw.listener_addr("web").await.expect("listener");
    let got = page(web, "site.test", "/").await;
    assert!(got.contains("<h1>one</h1>"), "{got}");
    assert!(
        page(web, "site.test", "/.env")
            .await
            .starts_with("HTTP/1.1 404"),
        "never unpacked, never served"
    );
    let first_version = v["version"].clone();

    let (s, r2) = op
        .upload(
            "/api/v1/sites/blog/releases",
            tar_gz(&[("index.html", b"<h1>two</h1>")], &[]),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{r2}");
    let root2 = r2["root"].as_str().expect("root").to_owned();
    let (s, v) = apply(&mut op, with_site(&root2)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(page(web, "site.test", "/").await.contains("<h1>two</h1>"));
    let second_version = v["version"].clone();

    // The listing says which release is served.
    let (s, list) = viewer.get("/api/v1/sites").await;
    assert_eq!(s, StatusCode::OK, "{list}");
    let rels = &list["sites"][0]["releases"];
    assert_eq!(
        (rels[0]["root"].as_str(), rels[0]["served"].as_bool()),
        (Some(root2.as_str()), Some(true)),
        "{list}"
    );
    assert_eq!(rels[1]["served"], false);

    // Rolling back the configuration brings the first release back.
    let (_, cur) = o.get("/api/v1/config").await;
    let (s, v) = o
        .post(
            &format!("/api/v1/config/versions/{}/rollback", first_version),
            json!({"base": cur["version"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(page(web, "site.test", "/").await.contains("<h1>one</h1>"));

    // A served release cannot be deleted; an unused one can.
    let id1 = r1["id"].as_str().expect("id");
    let id2 = r2["id"].as_str().expect("id");
    let (s, v, _) = op
        .call(
            Method::DELETE,
            &format!("/api/v1/sites/blog/releases/{id1}"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (s, v, _) = op.call(Method::DELETE, "/api/v1/sites/blog", None).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    // Nor while the gateway cannot say what it serves.
    let token = env.state.gateway.token_file();
    let aside = token.with_extension("aside");
    std::fs::rename(token, &aside).expect("token");
    for path in [
        format!("/api/v1/sites/blog/releases/{id1}"),
        "/api/v1/sites/blog".into(),
    ] {
        let (s, v, _) = op.call(Method::DELETE, &path, None).await;
        assert!(s.is_server_error(), "{path}: {s} {v}");
    }
    std::fs::rename(&aside, token).expect("token");
    assert!(Path::new(&root1).join("index.html").exists());
    let (s, _, _) = op
        .call(
            Method::DELETE,
            &format!("/api/v1/sites/blog/releases/{id2}"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(!Path::new(&root2).exists());
    // A version whose release was deleted is refused; the site keeps
    // serving what it served.
    let (_, cur) = o.get("/api/v1/config").await;
    let (s, v) = o
        .post(
            &format!("/api/v1/config/versions/{second_version}/rollback"),
            json!({"base": cur["version"]}),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(v.to_string().contains("not a release"), "{v}");
    assert!(page(web, "site.test", "/").await.contains("<h1>one</h1>"));

    // Uploaded files are never run, not even by an owner's PHP route.
    let mut d = with_site(&root1);
    d["routes"][1]["action"] = json!({"type": "php", "root": root1, "fpm": "127.0.0.1:9000"});
    let (s, v) = apply(&mut o, d).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(v.to_string().contains("never run"), "{v}");

    // Links and escapes refuse the whole upload; the refusal is audited.
    for bad in [
        tar_gz(&[("index.html", b"x")], &[("evil", b'2')]),
        tar_gz(&[("../../escape.html", b"x")], &[]),
    ] {
        let (s, v) = op.upload("/api/v1/sites/blog/releases", bad).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }
    assert!(
        !dir.join("escape.html").exists()
            && !dir.parent().expect("parent").join("escape.html").exists()
    );
    let (s, list) = viewer.get("/api/v1/sites").await;
    assert_eq!(
        (s, list["sites"][0]["releases"].as_array().map(Vec::len)),
        (StatusCode::OK, Some(1))
    );
    let (_, audit) = o.get("/api/v1/audit?limit=50").await;
    let text = audit.to_string();
    for action in [
        "site.release_uploaded",
        "site.release_deleted",
        "site.release_refused",
    ] {
        assert!(text.contains(action), "{action} audited");
    }
    // Names cannot reach outside the folder.
    let (s, _) = op
        .upload(
            "/api/v1/sites/..%2Fx/releases",
            tar_gz(&[("i.html", b"x")], &[]),
        )
        .await;
    assert!(
        s == StatusCode::BAD_REQUEST || s == StatusCode::NOT_FOUND,
        "{s}"
    );
}

/// An upload that stops arriving does not hold one of the two upload
/// slots for good: it is answered 408 when its time is over, its partial
/// file is removed, and the next upload goes through. While it stalls,
/// other requests are served.
#[actix_web::test]
async fn a_stalled_upload_gives_its_slot_back() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dir = tmpdir("sites-stall");
    let real = std::fs::canonicalize(&dir).expect("dir");
    let sites = Arc::new(
        ployrix_gateway_admin::sites::Sites::open(&real)
            .expect("sites")
            .with_upload_time(std::time::Duration::from_millis(700)),
    );
    let env = start_full("127.0.0.1", |p| p.sites = Some(sites.clone())).await;
    let (mut o, _, _) = owner(&env).await;

    // Two senders (as many as there are slots) announce a large archive,
    // send a little and stop.
    let mut stalled = Vec::new();
    for _ in 0..2 {
        let mut s = tokio::net::TcpStream::connect(env.addr)
            .await
            .expect("connect");
        let head = format!(
            "POST /api/v1/sites/blog/releases HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nX-CSRF-Token: {}\r\nContent-Type: application/octet-stream\r\nContent-Length: 1000000\r\n\r\n",
            env.addr,
            o.cookie.as_deref().expect("cookie"),
            o.csrf.as_deref().expect("csrf"),
        );
        s.write_all(head.as_bytes()).await.expect("head");
        s.write_all(&[0x1f, 0x8b, 8, 0]).await.expect("some bytes");
        stalled.push(s);
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    // The panel answers other requests meanwhile.
    let (s, v) = o.get("/api/v1/sites").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for mut s in stalled {
        let mut answer = vec![0u8; 512];
        let n = tokio::time::timeout(std::time::Duration::from_secs(10), s.read(&mut answer))
            .await
            .expect("the stalled upload is answered")
            .expect("read");
        let answer = String::from_utf8_lossy(&answer[..n]).into_owned();
        assert!(answer.starts_with("HTTP/1.1 408"), "{answer}");
    }
    // Nothing of them is left, and the slots are free again.
    let left: Vec<_> = std::fs::read_dir(real.join(".uploads"))
        .map(|d| d.filter_map(|e| e.ok()).map(|e| e.file_name()).collect())
        .unwrap_or_default();
    assert!(left.is_empty(), "{left:?}");
    let archive = tar_gz(&[("index.html", b"<h1>one</h1>")], &[]);
    let (s, v) = o.upload("/api/v1/sites/blog/releases", archive).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
}

#[actix_web::test]
async fn without_a_sites_folder_uploads_are_off() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let (s, v) = b.get("/api/v1/sites").await;
    assert_eq!((s, &v["enabled"]), (StatusCode::OK, &json!(false)));
    let (s, v) = b.upload("/api/v1/sites/x/releases", vec![1, 2, 3]).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{v}");
    assert!(v.to_string().contains("--sites-dir"));
}

/// Runs the management CLI against `env` with an API token of `scopes`.
async fn cli_runner(
    env: &Env,
    b: &mut Browser,
    scopes: Value,
    tag: &str,
) -> impl Fn(&[&str]) -> tokio::task::JoinHandle<std::process::Output> + use<> {
    use std::os::unix::fs::PermissionsExt as _;
    let (s, v) = b
        .post(
            "/api/v1/tokens",
            json!({"name": tag, "scopes": scopes, "days": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let dir = tmpdir(tag);
    let token_file = dir.join("token");
    std::fs::write(&token_file, v["token"].as_str().expect("token")).expect("token");
    std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let url = format!("http://{}", env.addr);
    move |a: &[&str]| {
        let args: Vec<String> = a.iter().map(|s| (*s).to_owned()).collect();
        let (url, token_file) = (url.clone(), token_file.clone());
        tokio::task::spawn_blocking(move || {
            crate::cli_output(
                std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-admin"))
                    .args(&args)
                    .arg("--url")
                    .arg(&url)
                    .arg("--token-file")
                    .arg(&token_file)
                    .env_remove("PLOYRIX_GATEWAY_TOKEN"),
            )
        })
    }
}

fn out(o: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[actix_web::test]
async fn sites_are_uploaded_served_and_deleted_from_the_cli() {
    let dir = tmpdir("cli-sites");
    let sites = Arc::new(
        ployrix_gateway_admin::sites::Sites::open(&std::fs::canonicalize(&dir).expect("dir"))
            .expect("sites"),
    );
    let env = start_full("127.0.0.1", |p| p.sites = Some(sites.clone())).await;
    let (mut o, _, _) = owner(&env).await;
    let run = cli_runner(
        &env,
        &mut o,
        json!(["read", "config_write"]),
        "cli-sites-token",
    )
    .await;

    let work = tmpdir("cli-sites-files");
    let archive = work.join("site.tar.gz");
    std::fs::write(
        &archive,
        tar_gz(
            &[("dist/index.html", b"<h1>cli</h1>"), ("dist/.env", b"S")],
            &[],
        ),
    )
    .expect("archive");
    let a = archive.to_str().expect("path");

    let o1 = run(&["site", "upload", "docs", a]).await.expect("join");
    assert!(o1.status.success(), "{}", out(&o1));
    let text = out(&o1);
    assert!(
        text.contains("1 file(s)") && text.contains("1 hidden entries left out"),
        "{text}"
    );
    let o2 = run(&["site", "list", "--json"]).await.expect("join");
    let listed: Value =
        serde_json::from_slice(&o2.stdout).unwrap_or_else(|_| panic!("{}", out(&o2)));
    let release = listed[0]["release"].as_str().expect("release").to_owned();
    assert_eq!(listed[0]["served"], false, "{listed}");

    // The route must exist: put a static route on the running document.
    let (_, cur) = o.get("/api/v1/config").await;
    let mut d = cur["document"].clone();
    let root = sites.list().expect("list")[0].releases[0].root.clone();
    d["routes"].as_array_mut().expect("routes").push(
        json!({"id": "site", "tenant": "t", "listeners": ["web"], "hosts": ["site.test"],
               "action": {"type": "static", "root": root}}),
    );
    let (s, v) = apply(&mut o, d).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let o3 = run(&["site", "upload", "docs", a]).await.expect("join");
    assert!(o3.status.success(), "{}", out(&o3));
    let listed: Value =
        serde_json::from_slice(&run(&["site", "list", "--json"]).await.expect("join").stdout)
            .expect("json");
    let second = listed
        .as_array()
        .expect("list")
        .iter()
        .find(|r| r["release"] != release.as_str())
        .and_then(|r| r["release"].as_str())
        .expect("second release")
        .to_owned();

    let dry = run(&["site", "serve", "docs", &second, "site", "--dry-run"])
        .await
        .expect("join");
    assert!(
        dry.status.success() && out(&dry).contains("dry run"),
        "{}",
        out(&dry)
    );
    let served = run(&["site", "serve", "docs", &second, "site"])
        .await
        .expect("join");
    assert!(served.status.success(), "{}", out(&served));
    let web = env.gw.listener_addr("web").await.expect("listener");
    assert!(page(web, "site.test", "/").await.contains("<h1>cli</h1>"));
    assert!(
        page(web, "site.test", "/.env")
            .await
            .starts_with("HTTP/1.1 404")
    );

    // Served releases and sites are not deleted; others are, with --yes.
    let no = run(&["site", "delete", "docs", &second, "--yes"])
        .await
        .expect("join");
    assert_eq!(no.status.code(), Some(4), "served: {}", out(&no));
    let no = run(&["site", "delete", "docs", &release])
        .await
        .expect("join");
    assert_eq!(no.status.code(), Some(2), "needs --yes: {}", out(&no));
    let yes = run(&["site", "delete", "docs", &release, "--yes"])
        .await
        .expect("join");
    assert!(yes.status.success(), "{}", out(&yes));
    // Names that are not identifiers never change the request path.
    let bad = run(&["site", "delete", "../x", "--yes"])
        .await
        .expect("join");
    assert!(!bad.status.success(), "{}", out(&bad));
    let missing = run(&["site", "serve", "docs", "nope", "site"])
        .await
        .expect("join");
    assert_eq!(missing.status.code(), Some(1), "{}", out(&missing));
}

/// A panel with one release of the site `docs`, and the command line with a
/// token that may change the configuration.
async fn with_a_release(
    tag: &str,
) -> (
    Env,
    Browser,
    ployrix_gateway_admin::sites::Release,
    impl Fn(&[&str]) -> tokio::task::JoinHandle<std::process::Output>,
) {
    let dir = std::fs::canonicalize(tmpdir(tag)).expect("dir");
    let sites = Arc::new(ployrix_gateway_admin::sites::Sites::open(&dir).expect("sites"));
    let env = start_full("127.0.0.1", |p| p.sites = Some(sites.clone())).await;
    let (mut o, _, _) = owner(&env).await;
    let scopes = json!(["read", "config_write"]);
    let run = cli_runner(&env, &mut o, scopes, &format!("{tag}-token")).await;
    let archive = tmpdir(&format!("{tag}-files")).join("site.tar.gz");
    std::fs::write(&archive, tar_gz(&[("index.html", b"<h1>docs</h1>")], &[])).expect("archive");
    let a = archive.to_str().expect("path");
    let up = run(&["site", "upload", "docs", a]).await.expect("join");
    assert!(up.status.success(), "{}", out(&up));
    let release = sites.list().expect("list")[0].releases[0].clone();
    (env, o, release, run)
}

/// A route may have led to an application before; the settings of a static
/// one stay.
#[actix_web::test]
async fn a_release_takes_the_place_of_what_the_route_did() {
    let (_env, mut o, release, run) = with_a_release("cli-serve").await;

    let (_, cur) = o.get("/api/v1/config").await;
    let mut d = cur["document"].clone();
    assert_eq!(d["routes"][0]["action"]["type"], "forward", "{d}");
    d["routes"].as_array_mut().expect("routes").push(
        json!({"id": "spa", "tenant": "t", "listeners": ["web"], "hosts": ["spa.test"],
               "action": {"type": "static", "root": "/srv/spa", "index": ["home.html"],
                          "fallback": "/index.html", "cache_control": "no-cache"}}),
    );
    let (s, v) = apply(&mut o, d).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    for (route, action) in [
        ("r", json!({"type": "static", "root": release.root})),
        (
            "spa",
            json!({"type": "static", "root": release.root, "index": ["home.html"],
                   "fallback": "/index.html", "cache_control": "no-cache"}),
        ),
    ] {
        let served = run(&["site", "serve", "docs", &release.id, route])
            .await
            .expect("join");
        assert!(served.status.success(), "{route}: {}", out(&served));
        let (_, now) = o.get("/api/v1/config").await;
        let routes = now["document"]["routes"].as_array().expect("routes");
        let r = routes.iter().find(|r| r["id"] == route).expect("route");
        for (field, value) in action.as_object().expect("fields") {
            assert_eq!(&r["action"][field], value, "{r}");
        }
        assert!(r["action"].get("upstream").is_none(), "{r}");
    }
}

/// Only an application's answers are cached, asked for again or copied: that
/// goes with the action it was for, and is named.
#[actix_web::test]
async fn a_release_takes_off_what_only_an_application_has() {
    let (_env, mut o, release, run) = with_a_release("cli-serve-off").await;
    let (_, cur) = o.get("/api/v1/config").await;
    let mut d = cur["document"].clone();
    d["cache"] = json!({"memory_bytes": 8 << 20, "max_object_bytes": 1 << 20});
    let of = |id: &str, more: Value| {
        let mut r = json!({"id": id, "tenant": "t", "listeners": ["web"],
                           "hosts": [format!("{id}.test")]});
        for (k, v) in more.as_object().expect("fields") {
            r[k] = v.clone();
        }
        r
    };
    let upstream = d["routes"][0]["action"]["upstream"].clone();
    let other = json!({"id": "other", "tenant": "t", "targets": [{"address": "10.0.0.7:80"}]});
    d["upstreams"].as_array_mut().expect("list").push(other);
    let php = json!({"type": "php", "root": "/var/www/wp", "fpm": "10.0.0.9:9000",
                     "index": ["index.php"], "front_controller": "/index.php"});
    d["routes"].as_array_mut().expect("routes").extend([
        of(
            "wp",
            json!({"action": php.clone(), "middlewares": {
                "cache": {"preset": "wordpress"}, "compress": true,
                "browser_cache": {"preset": "wordpress"},
                "login_guard": {"preset": "wordpress"}}}),
        ),
        of(
            "off",
            json!({"action": php, "middlewares": {
                "cache": {"preset": "wordpress"}, "disabled": ["cache"]}}),
        ),
        of(
            "app",
            json!({"action": {"type": "forward", "upstream": upstream},
                   "retry": {"attempts": 2},
                   "mirror": {"upstream": "other", "percent": 10}}),
        ),
    ]);
    let (s, v) = apply(&mut o, d).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    for (route, gone) in [
        ("wp", &["cache"][..]),
        ("off", &["cache"]),
        ("app", &["retry", "mirror"]),
    ] {
        let named = format!("only an application can have it: {}", gone.join(", "));
        let serve = ["site", "serve", "docs", release.id.as_str(), route];
        let dry = [&serve[..], &["--dry-run"]].concat();
        let dry = run(&dry).await.expect("join");
        assert!(dry.status.success(), "{route}: {}", out(&dry));
        assert!(out(&dry).contains(&named), "{route}: {}", out(&dry));
        for name in gone {
            let line = format!("{name} (was ");
            assert!(out(&dry).contains(&line), "{route}: {}", out(&dry));
        }
        let served = run(&serve).await.expect("join");
        assert!(served.status.success(), "{route}: {}", out(&served));
        assert!(out(&served).contains(&named), "{route}: {}", out(&served));

        let (_, now) = o.get("/api/v1/config").await;
        let routes = now["document"]["routes"].as_array().expect("routes");
        let r = routes.iter().find(|r| r["id"] == route).expect("route");
        assert_eq!(r["action"]["root"], release.root.as_str(), "{r}");
        for name in gone {
            assert!(r[name].is_null() && r["middlewares"][name].is_null(), "{r}");
        }
        assert!(r["middlewares"]["disabled"].is_null(), "{r}");
        // What files can have as well stays.
        if route == "wp" {
            assert_eq!(r["middlewares"]["compress"], true, "{r}");
            assert!(r["middlewares"]["login_guard"].is_object(), "{r}");
        }
        // The next release changes the folder and nothing else.
        let again = run(&serve).await.expect("join");
        assert!(out(&again).contains("already served"), "{}", out(&again));
    }
}

/// The other name of a domain has the site's files as well, behind its
/// redirect. It gets the new release along, so that the old one can be deleted.
#[actix_web::test]
async fn the_other_name_of_a_domain_gets_the_new_release_too() {
    let (_env, mut o, first, run) = with_a_release("cli-serve-names").await;
    let archive = tmpdir("cli-serve-names-second").join("site.tar.gz");
    std::fs::write(&archive, tar_gz(&[("index.html", b"<h1>new</h1>")], &[])).expect("archive");
    let archive = archive.to_str().expect("path");
    let up = run(&["site", "upload", "docs", archive, "--json"]);
    let up = up.await.expect("join");
    let up: Value = serde_json::from_slice(&up.stdout).expect("json");
    let second = up["id"].as_str().expect("second release");
    let added = run(&[
        "domain",
        "add",
        "shop.test",
        "--target",
        &first.root,
        "--no-https",
    ]);
    let added = added.await.expect("join");
    assert!(added.status.success(), "{}", out(&added));
    let (_, cur) = o.get("/api/v1/config").await;
    let of = |host: &str| {
        let routes = cur["document"]["routes"].as_array().expect("routes");
        let r = routes.iter().find(|r| r["hosts"] == json!([host]));
        r.expect(host)["id"].as_str().expect("id").to_owned()
    };
    let (main, other) = (of("shop.test"), of("www.shop.test"));

    let served = run(&["site", "serve", "docs", second, &main]);
    let served = served.await.expect("join");
    assert!(served.status.success(), "{}", out(&served));
    let along = format!("route {other}, which redirects to it, has the release too");
    assert!(out(&served).contains(&along), "{}", out(&served));
    let delete = ["site", "delete", "docs", first.id.as_str(), "--yes"];

    // Nobody sees the files there, and that is said.
    let serve = ["site", "serve", "docs", second, other.as_str()];
    let says = "its redirect to http://shop.test answers first";
    for more in [&["--dry-run"][..], &[], &[]] {
        let yes = run(&[&serve[..], more].concat()).await.expect("join");
        assert!(yes.status.success(), "{more:?}: {}", out(&yes));
        assert!(out(&yes).contains(says), "{more:?}: {}", out(&yes));
    }
    let yes = run(&delete).await.expect("join");
    assert!(yes.status.success(), "{}", out(&yes));
}

/// A redirect answers before any file: the release would be there for nobody.
#[actix_web::test]
async fn a_release_is_not_put_behind_a_redirect() {
    let (env, mut o, release, run) = with_a_release("cli-serve-away").await;
    let added = run(&[
        "domain",
        "add",
        "old.test",
        "--redirect-to",
        "https://new.test",
        "--no-https",
    ]);
    let added = added.await.expect("join");
    assert!(added.status.success(), "{}", out(&added));
    let (_, before) = o.get("/api/v1/config").await;
    let serve = [
        "site",
        "serve",
        "docs",
        release.id.as_str(),
        "domain-old-test",
    ];
    for more in [&["--dry-run"][..], &[]] {
        let no = run(&[&serve[..], more].concat()).await.expect("join");
        assert_eq!(no.status.code(), Some(3), "{more:?}: {}", out(&no));
        assert!(
            out(&no).contains("route domain-old-test redirects to https://new.test"),
            "{}",
            out(&no)
        );
    }
    let (_, now) = o.get("/api/v1/config").await;
    assert_eq!(now["version"], before["version"]);

    // One that is switched off, or for some paths only, leaves the rest to
    // the files.
    let mut d = now["document"].clone();
    let routes = d["routes"].as_array_mut().expect("routes");
    let r = (routes.iter_mut().find(|r| r["id"] == "domain-old-test")).expect("route");
    r["middlewares"]["disabled"] = json!(["redirect"]);
    let (s, v) = apply(&mut o, d).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let yes = run(&serve).await.expect("join");
    assert!(yes.status.success(), "{}", out(&yes));
    let web = env.gw.listener_addr("web").await.expect("listener");
    assert!(page(web, "old.test", "/").await.contains("<h1>docs</h1>"));
}
