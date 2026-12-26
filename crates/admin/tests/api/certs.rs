//! TLS inventory, PEM import and renew-now through the management API,
//! against a real gateway: the import is checked and stored by the
//! gateway, applied with `base` like any change, served, listed, and the
//! key never leaves the gateway's state directory.

use super::*;

fn pair(names: &[&str]) -> (String, String) {
    let params =
        rcgen::CertificateParams::new(names.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
            .expect("params");
    let key = rcgen::KeyPair::generate().expect("key");
    let cert = params.self_signed(&key).expect("cert");
    (cert.pem(), key.serialize_pem())
}

async fn api_token(b: &mut Browser, scopes: Value) -> String {
    let (s, v) = b
        .post(
            "/api/v1/tokens",
            json!({"name": "certs", "scopes": scopes, "days": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["token"].as_str().expect("token").to_owned()
}

fn client(env: &Env, token: &str) -> ployrix_gateway_admin::client::Client {
    ployrix_gateway_admin::client::Client::new(&ployrix_gateway_admin::client::Target {
        url: format!("http://{}", env.addr),
        token: zeroize::Zeroizing::new(token.to_owned()),
        ca_file: None,
    })
    .expect("client")
}

#[actix_web::test]
async fn a_pem_pair_is_imported_applied_with_base_and_listed() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let c = client(
        &env,
        &api_token(
            &mut b,
            json!(["read", "config_write", "certificates", "audit", "settings"]),
        )
        .await,
    );
    let (cert, key) = pair(&["secure.test", "www.secure.test"]);

    let plan = c
        .ok(
            Method::POST,
            "/api/v1/certificates/import",
            Some(&json!({"name": "secure", "cert_pem": cert, "key_pem": key, "hosts": ["secure.test"]})),
        )
        .await
        .expect("import");
    assert_eq!(plan["valid"], true, "{plan}");
    assert!(
        plan["notes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n.as_str().unwrap().contains("self-signed")),
        "{plan}"
    );
    assert_eq!(
        plan["certificate"]["names"],
        json!(["secure.test", "www.secure.test"])
    );
    let entry = &plan["document"]["certificates"][0];
    assert_eq!(entry["hosts"], json!(["secure.test"]));
    let key_path = entry["key_path"].as_str().expect("key path").to_owned();
    assert_eq!(std::fs::read_to_string(&key_path).expect("stored key"), key);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // The answer carries no key material.
    assert!(!plan.to_string().contains("PRIVATE KEY"));
    // Nothing applied by importing.
    assert_eq!(env.gw.status().await.certificates, 0);

    let base = plan["version"].as_i64().expect("version");
    c.ok(
        Method::PUT,
        "/api/v1/config",
        Some(&json!({"document": plan["document"], "base": base, "note": "import secure"})),
    )
    .await
    .expect("apply");
    assert_eq!(env.gw.status().await.certificates, 1);

    let inv = c
        .ok(Method::GET, "/api/v1/certificates", None)
        .await
        .expect("inventory");
    let item = &inv[0];
    assert_eq!(item["name"], "secure");
    assert_eq!(item["source"], "file");
    assert_eq!(item["certificate"]["self_signed"], true);
    assert!(
        item["certificate"]["not_after_unix"]
            .as_u64()
            .is_some_and(|t| t > 1_800_000_000)
    );
    assert!(item.get("problem").is_none(), "{item}");
    assert!(!inv.to_string().contains("PRIVATE KEY"));

    // Audit names the import, never the key.
    let audit = c
        .ok(Method::GET, "/api/v1/audit?limit=20", None)
        .await
        .expect("audit");
    assert!(
        audit.to_string().contains("certificate.imported"),
        "{audit}"
    );
    assert!(!audit.to_string().contains("PRIVATE KEY"));
}

#[actix_web::test]
async fn bad_pairs_scopes_and_unknown_renewals_are_refused() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let c = client(
        &env,
        &api_token(
            &mut b,
            json!(["read", "config_write", "certificates", "audit"]),
        )
        .await,
    );
    let (cert, _) = pair(&["a.test"]);
    let (_, other) = pair(&["a.test"]);
    let e = c
        .ok(
            Method::POST,
            "/api/v1/certificates/import",
            Some(&json!({"name": "a", "cert_pem": cert, "key_pem": other})),
        )
        .await
        .unwrap_err();
    assert_eq!(e.status(), Some(422), "{e}");
    assert!(e.to_string().contains("does not match"), "{e}");
    let (good, good_key) = pair(&["a.test"]);
    let e = c
        .ok(
            Method::POST,
            "/api/v1/certificates/import",
            Some(&json!({"name": "a", "cert_pem": good, "key_pem": good_key, "hosts": ["b.test"]})),
        )
        .await
        .unwrap_err();
    // The gateway checks the hosts before it writes anything.
    assert_eq!(e.status(), Some(422), "{e}");
    assert!(e.to_string().contains("does not name 'b.test'"), "{e}");
    let audit = c
        .ok(Method::GET, "/api/v1/audit?limit=20", None)
        .await
        .expect("audit");
    assert!(
        audit.to_string().contains("certificate.import_refused"),
        "{audit}"
    );
    assert!(!audit.to_string().contains("PRIVATE KEY"));

    let e = c
        .ok(Method::POST, "/api/v1/certificates/nope/renew", None)
        .await
        .unwrap_err();
    assert_eq!(e.status(), Some(404), "{e}");

    // Without the certificates scope: reads only.
    let ro = client(
        &env,
        &api_token(&mut b, json!(["read", "config_write"])).await,
    );
    assert!(
        ro.ok(Method::GET, "/api/v1/certificates", None)
            .await
            .is_ok()
    );
    let (cert, key) = pair(&["a.test"]);
    let e = ro
        .ok(
            Method::POST,
            "/api/v1/certificates/import",
            Some(&json!({"name": "a", "cert_pem": cert, "key_pem": key})),
        )
        .await
        .unwrap_err();
    assert_eq!(e.status(), Some(403), "{e}");
    let e = ro
        .ok(Method::POST, "/api/v1/certificates/x/renew", None)
        .await
        .unwrap_err();
    assert_eq!(e.status(), Some(403), "{e}");
}

#[actix_web::test]
async fn renew_now_queues_a_configured_acme_certificate() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let c = client(
        &env,
        &api_token(
            &mut b,
            json!(["read", "config_write", "certificates", "audit", "settings"]),
        )
        .await,
    );
    let storage = tmpdir("acme");
    let mut d = doc("a.test");
    // A CA nobody answers: the issuance attempts fail fast and are retried
    // with back-off; renew-now overrides that wait once.
    d["acme"] = json!({
        "directory_url": "https://127.0.0.1:9/directory",
        "agree_to_terms": true,
        "storage_dir": storage,
        "certificates": [{"name": "auto", "hosts": ["a.test"]}]
    });
    let cur = c
        .ok(Method::GET, "/api/v1/config", None)
        .await
        .expect("config");
    let base = cur["version"].as_i64();
    let mut body = json!({"document": d, "note": "acme"});
    if let Some(v) = base {
        body["base"] = json!(v);
    }
    c.ok(Method::PUT, "/api/v1/config", Some(&body))
        .await
        .expect("apply acme");

    let q = c
        .ok(Method::POST, "/api/v1/certificates/auto/renew", None)
        .await
        .expect("renew");
    assert_eq!(q["queued"], "auto");
    let inv = c
        .ok(Method::GET, "/api/v1/certificates", None)
        .await
        .expect("inventory");
    let auto = inv
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == "auto")
        .expect("listed");
    assert_eq!(auto["source"], "acme");
    let audit = c
        .ok(Method::GET, "/api/v1/audit?limit=20", None)
        .await
        .expect("audit");
    assert!(
        audit.to_string().contains("certificate.renew_requested"),
        "{audit}"
    );

    // An import the gateway stores but the panel cannot plan (the name
    // belongs to the ACME certificate) leaves no key behind.
    let (cert, key) = pair(&["a.test"]);
    let probe = c
        .ok(
            Method::POST,
            "/api/v1/certificates/import",
            Some(&json!({"name": "probe", "cert_pem": cert, "key_pem": key})),
        )
        .await
        .expect("probe import");
    let store = std::path::PathBuf::from(
        probe["document"]["certificates"][0]["key_path"]
            .as_str()
            .expect("key"),
    )
    .ancestors()
    .nth(3)
    .expect("certificates folder")
    .to_path_buf();
    let before = keys(&store);
    assert_eq!(before.len(), 1, "{before:?}");
    let (cert, key) = pair(&["a.test"]);
    let e = c
        .ok(
            Method::POST,
            "/api/v1/certificates/import",
            Some(&json!({"name": "auto", "cert_pem": cert, "key_pem": key})),
        )
        .await
        .unwrap_err();
    assert_eq!(e.status(), Some(400), "{e}");
    assert!(e.to_string().contains("automatic (ACME)"), "{e}");
    assert_eq!(keys(&store), before, "the refused import's key was removed");
}

/// Key files under the gateway's imported certificates (`<state>/certificates`).
fn keys(certificates: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for name in std::fs::read_dir(certificates)
        .into_iter()
        .flatten()
        .flatten()
    {
        for stamp in std::fs::read_dir(name.path())
            .into_iter()
            .flatten()
            .flatten()
        {
            let k = stamp.path().join("key.pem");
            if k.exists() {
                out.push(k);
            }
        }
    }
    out.sort();
    out
}

#[actix_web::test]
async fn imports_nobody_uses_are_removed_and_used_keys_never_are() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let c = client(
        &env,
        &api_token(
            &mut b,
            json!(["read", "config_write", "certificates", "audit", "settings"]),
        )
        .await,
    );
    let import = |name: &str, host: &str| {
        let (cert, key) = pair(&[host]);
        json!({"name": name, "cert_pem": cert, "key_pem": key})
    };

    // One pair applied: the running configuration uses it.
    let plan = c
        .ok(
            Method::POST,
            "/api/v1/certificates/import",
            Some(&import("used", "used.test")),
        )
        .await
        .expect("import");
    let used_key = std::path::PathBuf::from(
        plan["document"]["certificates"][0]["key_path"]
            .as_str()
            .expect("key"),
    );
    let store = used_key
        .ancestors()
        .nth(3)
        .expect("certificates folder")
        .to_path_buf();
    c.ok(
        Method::PUT,
        "/api/v1/config",
        Some(&json!({"document": plan["document"], "base": plan["version"], "note": "used"})),
    )
    .await
    .expect("apply");

    // A pair whose configuration the gateway refuses (failed activation).
    let plan = c
        .ok(
            Method::POST,
            "/api/v1/certificates/import",
            Some(&import("refused", "refused.test")),
        )
        .await
        .expect("import");
    let refused_key = std::path::PathBuf::from(
        plan["document"]["certificates"][1]["key_path"]
            .as_str()
            .expect("key"),
    );
    let mut bad = plan["document"].clone();
    bad["routes"][0]["action"]["upstream"] = json!("missing");
    let e = c
        .ok(
            Method::PUT,
            "/api/v1/config",
            Some(&json!({"document": bad, "base": plan["version"], "note": "refused"})),
        )
        .await
        .unwrap_err();
    assert_eq!(e.status(), Some(422), "{e}");
    // A plan nobody applies.
    let plan = c
        .ok(
            Method::POST,
            "/api/v1/certificates/import",
            Some(&import("left", "left.test")),
        )
        .await
        .expect("import");
    let left_key = std::path::PathBuf::from(
        plan["document"]["certificates"][1]["key_path"]
            .as_str()
            .expect("key"),
    );
    assert_eq!(keys(&store), {
        let mut k = vec![used_key.clone(), refused_key.clone(), left_key.clone()];
        k.sort();
        k
    });

    // Within the grace period nothing goes; past it, only what nobody uses.
    let v = c
        .ok(Method::POST, "/api/v1/certificates/prune", Some(&json!({})))
        .await
        .expect("prune");
    assert_eq!(v["removed"], 0, "{v}");
    let v = c
        .ok(
            Method::POST,
            "/api/v1/certificates/prune",
            Some(&json!({"older_than_seconds": 0})),
        )
        .await
        .expect("prune");
    assert_eq!(v["removed"], 2, "{v}");
    assert_eq!(keys(&store), std::slice::from_ref(&used_key));

    // Taken out of the running configuration, the pair stays: an applied
    // version names it and may be rolled back to.
    let (_, cur) = b.get("/api/v1/config").await;
    let mut doc = cur["document"].clone();
    doc.as_object_mut().expect("object").remove("certificates");
    c.ok(
        Method::PUT,
        "/api/v1/config",
        Some(&json!({"document": doc, "base": cur["version"], "note": "drop cert"})),
    )
    .await
    .expect("apply");
    let v = c
        .ok(
            Method::POST,
            "/api/v1/certificates/prune",
            Some(&json!({"older_than_seconds": 0})),
        )
        .await
        .expect("prune");
    assert_eq!(v["removed"], 0, "{v}");
    assert!(used_key.exists());

    // Refused imports, again and again, write nothing.
    for _ in 0..5 {
        let (cert, _) = pair(&["x.test"]);
        let (_, other) = pair(&["x.test"]);
        assert!(
            c.ok(
                Method::POST,
                "/api/v1/certificates/import",
                Some(&json!({"name": "x", "cert_pem": cert, "key_pem": other})),
            )
            .await
            .is_err()
        );
        let mut wide = import("x", "x.test");
        wide["hosts"] = json!(["y.test"]);
        assert!(
            c.ok(Method::POST, "/api/v1/certificates/import", Some(&wide))
                .await
                .is_err()
        );
    }
    assert_eq!(keys(&store), std::slice::from_ref(&used_key));
    assert!(
        !std::fs::read_dir(&store)
            .expect("read")
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with(".staging-")),
        "no staging folder left"
    );

    // Pruning needs the certificates permission, and is audited.
    let ro = client(
        &env,
        &api_token(&mut b, json!(["read", "config_write"])).await,
    );
    let e = ro
        .ok(Method::POST, "/api/v1/certificates/prune", Some(&json!({})))
        .await
        .unwrap_err();
    assert_eq!(e.status(), Some(403), "{e}");
    let audit = c
        .ok(Method::GET, "/api/v1/audit?limit=50", None)
        .await
        .expect("audit");
    assert!(
        audit.to_string().contains("certificate.imports_pruned"),
        "{audit}"
    );
    assert!(!audit.to_string().contains("PRIVATE KEY"));
}

#[actix_web::test]
async fn a_restart_removes_imports_a_crash_interrupted() {
    let dir = std::env::temp_dir().join(format!("ployrix-crash-import-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let stage = dir.join("certificates/.staging-1-0");
    std::fs::create_dir_all(&stage).expect("stage");
    std::fs::write(stage.join("key.pem"), "interrupted").expect("key");
    let published = dir.join("certificates/kept/1-0");
    std::fs::create_dir_all(&published).expect("published");
    std::fs::write(published.join("key.pem"), "published").expect("key");
    let _gw = ployrix_gateway::Gateway::new(Some(dir.clone()));
    assert!(!stage.exists(), "the staging folder is gone");
    assert!(
        published.join("key.pem").exists(),
        "published pairs wait for a prune"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[actix_web::test]
async fn certificates_are_imported_from_the_cli_and_refusals_write_nothing() {
    use std::os::unix::fs::PermissionsExt as _;
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let token = api_token(
        &mut b,
        json!(["read", "config_write", "certificates", "settings"]),
    )
    .await;
    let dir = std::env::temp_dir().join(format!("ployrix-cli-certs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let token_file = dir.join("token");
    std::fs::write(&token_file, &token).expect("token");
    std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let (cert, key) = pair(&["cli.test", "www.cli.test"]);
    let (_, other) = pair(&["cli.test"]);
    for (n, t) in [
        ("cert.pem", &cert),
        ("key.pem", &key),
        ("other.pem", &other),
    ] {
        std::fs::write(dir.join(n), t).expect("pem");
    }
    let url = format!("http://{}", env.addr);
    let run = |a: &[&str]| {
        let mut args: Vec<String> = a.iter().map(|s| (*s).to_owned()).collect();
        for (k, v) in [("--cert", "cert.pem"), ("--key", "key.pem")] {
            if !a.contains(&k) {
                args.extend([k.to_owned(), dir.join(v).display().to_string()]);
            }
        }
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
    };
    let text = |o: &std::process::Output| {
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    };

    // Refused: a key that is not the certificate's, hosts it does not name.
    let other = dir.join("other.pem").display().to_string();
    let o = run(&["certificate", "import", "cli", "--key", &other])
        .await
        .expect("join");
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    assert!(text(&o).contains("does not match"), "{}", text(&o));
    let o = run(&["certificate", "import", "cli", "--hosts", "elsewhere.test"])
        .await
        .expect("join");
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    // Nothing to prune: the refused imports wrote nothing.
    let (s, v) = b
        .post(
            "/api/v1/certificates/prune",
            json!({"older_than_seconds": 0}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (v["removed"].as_u64(), v["staging"].as_u64()),
        (Some(0), Some(0)),
        "{v}"
    );
    let o = run(&["certificate", "import", "cli", "--cert", "/nonexistent.pem"])
        .await
        .expect("join");
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));

    // A dry run checks and plans; nothing is applied.
    let o = run(&[
        "certificate",
        "import",
        "cli",
        "--hosts",
        "cli.test",
        "--dry-run",
    ])
    .await
    .expect("join");
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("removed after 24 hours"), "{}", text(&o));
    assert_eq!(env.gw.status().await.certificates, 0);

    // Applied as a version; the key never reaches the output.
    let o = run(&[
        "certificate",
        "import",
        "cli",
        "--hosts",
        "cli.test,www.cli.test",
        "--default",
    ])
    .await
    .expect("join");
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("applied"), "{}", text(&o));
    assert!(!text(&o).contains("PRIVATE KEY"));
    assert_eq!(env.gw.status().await.certificates, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The first domain with automatic certificates, planned in one request;
/// what an account may not apply is refused before it sees a plan.
#[actix_web::test]
async fn the_first_domain_with_https_is_planned_at_once() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let all = json!(["read", "config_write", "certificates", "settings"]);
    let c = client(&env, &api_token(&mut b, all).await);
    // A listener for HTTPS, with a certificate for another name.
    let (cert, key) = pair(&["other.test"]);
    let import =
        json!({"name": "other", "cert_pem": cert, "key_pem": key, "hosts": ["other.test"]});
    let p = c
        .ok(Method::POST, "/api/v1/certificates/import", Some(&import))
        .await
        .expect("import");
    let mut doc = p["document"].clone();
    doc["listeners"]
        .as_array_mut()
        .expect("listeners")
        .push(json!({"name": "secure", "address": "127.0.0.1:0", "protocol": "https"}));
    let body = json!({"document": doc, "base": p["version"]});
    c.ok(Method::PUT, "/api/v1/config", Some(&body))
        .await
        .expect("apply");

    let ask = |agree: bool| {
        json!({"domain": "shop.invalid", "https": true, "target": "10.0.0.5:8080",
               "acme": {"agree_to_terms": agree}})
    };
    let path = "/api/v1/domains/plan";
    let e = c
        .ok(Method::POST, path, Some(&ask(false)))
        .await
        .expect_err("nobody agreed");
    assert!(e.to_string().contains("terms of service"), "{e}");
    let p = c
        .ok(Method::POST, path, Some(&ask(true)))
        .await
        .expect("plan");
    assert_eq!(p["valid"], true, "{p}");
    assert_eq!(p["url"], "https://shop.invalid/");
    assert_eq!(p["names"], json!(["shop.invalid", "www.shop.invalid"]));
    let certificates = p["document"]["acme"]["certificates"].as_array();
    let hosts: Vec<&Value> = (certificates.expect("certificates").iter())
        .map(|c| &c["hosts"])
        .collect();
    assert_eq!(
        hosts,
        [&json!(["shop.invalid"]), &json!(["www.shop.invalid"])]
    );
    // (`invalid` is a name that never has an address.)
    let warnings = p["warnings"].as_array().expect("warnings");
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    // One that is there already needs neither an agreement nor DNS-01.
    let mut there = ask(false);
    there["domain"] = json!("other.test");
    there["canonical"] = json!("none");
    let p = c.ok(Method::POST, path, Some(&there)).await.expect("plan");
    assert!(p["document"].get("acme").is_none(), "{p}");

    // Where certificates are kept is a path on the host: an owner's to set.
    let less = json!(["read", "config_write", "certificates"]);
    let c = client(&env, &api_token(&mut b, less).await);
    let e = c
        .ok(Method::POST, path, Some(&ask(true)))
        .await
        .expect_err("not an owner's token");
    assert_eq!(e.status(), Some(403), "{e}");
}
