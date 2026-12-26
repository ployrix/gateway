//! The panel's assistants plan a change for somebody else to look at and to
//! apply: what the caller may not apply is said with the plan, in the words
//! of the apply.

use super::*;

#[actix_web::test]
async fn every_plan_says_what_only_an_owner_may_apply() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let (_, cur) = b.get("/api/v1/config").await;
    let mut d = doc("a.test");
    let own = json!({"id": "panel", "tenant": "system", "listeners": ["web"],
                     "hosts": ["panel.test"], "action": {"type": "respond", "status": 404}});
    d["routes"].as_array_mut().expect("routes").push(own);
    let (s, v) = b
        .put(
            "/api/v1/config",
            json!({"document": d, "base": cur["version"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let set = json!({"middlewares": {"compress": true}});
    let (s, v) = b.put("/api/v1/middleware-sets/small", set).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, t) = b
        .post(
            "/api/v1/tokens",
            json!({"name": "ops", "scopes": ["read", "config_write", "certificates"], "days": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let mut ops = Browser::new(env.addr);
    ops.bearer = t["token"].as_str().map(str::to_owned);

    let nginx = |target: &str| {
        let text = format!(
            "server {{ listen 80; server_name old.test; location / {{ proxy_pass http://{target}; }} }}"
        );
        json!({"source": "nginx", "text": text})
    };
    let php =
        |fpm: &str| json!({"route": "r", "app": "wordpress", "root": "/srv/shop", "fpm": fpm});
    let canary = |at: &str| json!({"upstream": "u", "canary": [at], "percent": 5});
    let key = rcgen::KeyPair::generate().expect("key");
    let params = rcgen::CertificateParams::new(vec!["shop.test".to_owned()]).expect("params");
    let cert = params.self_signed(&key).expect("cert").pem();
    let pair = json!({"name": "shop", "cert_pem": &cert, "key_pem": key.serialize_pem()});
    // Each for an owner alone, and one like it for anyone who may write.
    for (path, owners, anyones) in [
        (
            "/api/v1/migrate/plan",
            nginx("127.0.0.1:3000"),
            Some(nginx("10.0.0.5:3000")),
        ),
        (
            "/api/v1/presets/plan",
            php("127.0.0.1:9000"),
            Some(php("10.0.0.5:9000")),
        ),
        (
            "/api/v1/rollouts/plan",
            canary("127.0.0.1:80"),
            Some(canary("10.0.0.5:80")),
        ),
        (
            "/api/v1/middleware-sets/small/plan",
            json!({"routes": ["panel"]}),
            Some(json!({"routes": ["r"]})),
        ),
        (
            "/api/v1/certificates/import",
            pair, // Files on the host: always the owner's.
            None,
        ),
    ] {
        let (s, plan) = ops.post(path, owners.clone()).await;
        assert_eq!(s, StatusCode::OK, "{path}: {plan}");
        assert_eq!(plan["valid"], true, "{path}: {plan}");
        let refused = plan["refused"].as_str().unwrap_or_default();
        assert!(refused.contains("only an owner may"), "{path}: {plan}");
        let apply = json!({"document": plan["document"], "base": plan["version"]});
        let (s, v) = ops.put("/api/v1/config", apply).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{path}: {v}");
        assert_eq!(v["error"], plan["refused"], "{path}");

        let (s, plan) = b.post(path, owners).await;
        assert_eq!(s, StatusCode::OK, "{path}: {plan}");
        assert_eq!(plan.get("refused"), Some(&Value::Null), "{path}: {plan}");
        if let Some(body) = anyones {
            let (s, plan) = ops.post(path, body).await;
            assert_eq!(s, StatusCode::OK, "{path}: {plan}");
            assert_eq!(plan.get("refused"), Some(&Value::Null), "{path}: {plan}");
        }
    }

    // What an import leaves out for want of a certificate has advice that
    // whoever asks can follow.
    let (_, v) = b.get("/api/v1/config").await;
    let mut doc = v["document"].clone();
    (doc["listeners"].as_array_mut().expect("listeners"))
        .push(json!({"name": "secure", "address": "127.0.0.1:0", "protocol": "https"}));
    let dir = tmpdir("plans");
    let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert_path, &cert).expect("cert");
    std::fs::write(&key_path, key.serialize_pem()).expect("key");
    doc["certificates"] = json!([{"name": "shop", "hosts": ["shop.test"], "cert_path": cert_path, "key_path": key_path}]);
    let apply = json!({"document": doc, "base": v["version"]});
    let (s, v) = b.put("/api/v1/config", apply).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let site = "server { listen 443 ssl; server_name new.test; location / { proxy_pass http://10.0.0.5:3000; } }";
    let plain = "server { listen 80; server_name old.test; location / { proxy_pass http://10.0.0.5:3000; } }";
    for (who, says) in [(&mut b, "agree to"), (&mut ops, "an owner has to turn")] {
        let ask = |text: &str| json!({"source": "nginx", "text": text, "acme": {"agree_to_terms": false}});
        let (s, plan) = who.post("/api/v1/migrate/plan", ask(site)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{plan}");
        assert!(
            plan["error"].as_str().is_some_and(|e| e.contains(says)),
            "{plan}"
        );
        let both = format!("{site}\n{plain}");
        let (s, plan) = who.post("/api/v1/migrate/plan", ask(&both)).await;
        assert_eq!(s, StatusCode::OK, "{plan}");
        let left = plan["report"]["not_converted"].to_string();
        assert!(
            left.contains("needs a certificate") && left.contains(says),
            "{left}"
        );
    }
}

/// A plan that is not valid says why, and not who may apply it.
#[actix_web::test]
async fn a_plan_that_is_not_valid_is_not_called_refused() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let (_, plan) = b
        .post(
            "/api/v1/rollouts/plan",
            json!({"upstream": "u", "canary": ["no-port"], "percent": 5}),
        )
        .await;
    assert_eq!(plan["valid"], false, "{plan}");
    assert!(plan["error"].is_string(), "{plan}");
    assert_eq!(plan.get("refused"), Some(&Value::Null), "{plan}");
}
