//! `config apply` with a file that somebody wrote from scratch: it becomes
//! the whole configuration, also where it leaves the panel out.

use super::cli_e2e::token;
use super::traffic_e2e::cli;
use super::*;

const SCOPES: [&str; 3] = ["read", "config_write", "settings"];

/// The running document and its version.
async fn running(b: &mut Browser) -> (Value, Value) {
    let (s, v) = b.get("/api/v1/config").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    (v["version"].clone(), v["document"].clone())
}

/// Adds what the installer adds for a panel with a name, and gives back the
/// document as it runs then. It listens on a port the system picks, but for
/// `web`, which the panel's routes are on.
async fn with_the_panels_routes(b: &mut Browser) -> Value {
    let (base, mut doc) = running(b).await;
    let own = |id: &str, action: Value| {
        json!({"id": id, "tenant": "system", "listeners": ["web"],
               "hosts": ["admin.test"], "action": action})
    };
    let forward = json!({"type": "forward", "upstream": "ployrix-admin-panel"});
    let routes = doc["routes"].as_array_mut().expect("routes");
    routes.push(own("ployrix-admin-panel", forward));
    let to_https = own(
        "ployrix-admin-panel-https",
        json!({"type": "redirect_https"}),
    );
    let mut to_https = to_https;
    to_https["listeners"] = json!(["plain"]);
    routes.push(to_https);
    doc["listeners"]
        .as_array_mut()
        .expect("listeners")
        .push(json!({"name": "plain", "address": "127.0.0.1:0", "protocol": "http"}));
    doc["upstreams"]
        .as_array_mut()
        .expect("upstreams")
        .push(json!({"id": "ployrix-admin-panel", "tenant": "system",
               "targets": [{"address": "127.0.0.1:9"}]}));
    let (s, v) = b
        .put("/api/v1/config", json!({"document": doc, "base": base}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    running(b).await.1
}

fn write(dir: &Path, name: &str, v: &Value) -> String {
    let p = dir.join(name);
    std::fs::write(&p, v.to_string()).expect("write");
    p.to_string_lossy().into_owned()
}

/// The guides' files are whole documents of one site. With the panel at a
/// name of its own, such a file took the panel off the gateway, and with it
/// the way back.
#[actix_web::test]
async fn a_file_without_the_panels_own_routes_is_not_applied_unless_asked_to() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-apply");
    let w = token(&mut b, &dir, "writer", &SCOPES).await;
    let own = with_the_panels_routes(&mut b).await;
    let (version, _) = running(&mut b).await;

    let guide = write(&dir, "guide.json", &doc("shop.test"));
    for dry in [&[][..], &["--dry-run"]] {
        let args = [&["config", "apply", &guide][..], dry].concat();
        let (code, out) = cli(&env, &w, &args).await;
        assert_eq!(code, Some(3), "{out}");
        for said in [
            "ployrix-admin-panel",
            "ployrix-admin-panel-https",
            "config export",
            "--without-panel",
        ] {
            assert!(out.contains(said), "{said}: {out}");
        }
        assert_eq!(running(&mut b).await.0, version, "nothing applied");
    }
    // A script finds it where it finds every error.
    let (code, out) = cli(&env, &w, &["config", "apply", &guide, "--json"]).await;
    assert_eq!(code, Some(3), "{out}");
    let v: Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["ok"], false, "{v}");

    // The way it names: what runs now, with the change in it.
    let exported = dir.join("running.json");
    let exported = exported.to_string_lossy();
    let (code, out) = cli(&env, &w, &["config", "export", "--output", &exported]).await;
    assert_eq!(code, Some(0), "{out}");
    let text = std::fs::read_to_string(&*exported).expect("exported");
    let mut edited: Value = serde_json::from_str(&text).expect("json");
    edited["routes"][0]["hosts"] = json!(["shop.test"]);
    let edited = write(&dir, "edited.json", &edited);
    let (code, out) = cli(&env, &w, &["config", "apply", &edited]).await;
    assert_eq!(code, Some(0), "{out}");
    let (_, now) = running(&mut b).await;
    assert_eq!(now["routes"][0]["hosts"], json!(["shop.test"]), "{now}");
    assert_eq!(
        now["routes"].as_array().map(Vec::len),
        own["routes"].as_array().map(Vec::len)
    );

    // Who means it says so.
    let without = ["config", "apply", &guide, "--without-panel"];
    let (code, out) = cli(&env, &w, &without).await;
    assert_eq!(code, Some(0), "{out}");
    let (_, now) = running(&mut b).await;
    assert_eq!(now["routes"].as_array().map(Vec::len), Some(1), "{now}");
    // Nothing of the panel's is left to be missed.
    let (code, out) = cli(&env, &w, &["config", "apply", &guide]).await;
    assert_eq!(code, Some(0), "{out}");
}
