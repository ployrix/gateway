//! The command line's object, policy and read commands, run as the real
//! binary against a real panel and gateway.

use super::traffic_e2e::cli;
use super::*;

/// A token file (mode 600) for a token with `scopes`, made by the owner.
pub(super) async fn token(b: &mut Browser, dir: &Path, name: &str, scopes: &[&str]) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let (s, t) = b
        .post(
            "/api/v1/tokens",
            json!({"name": name, "scopes": scopes, "days": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let f = dir.join(name);
    std::fs::write(&f, t["token"].as_str().expect("token")).expect("token");
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    f
}

fn write(dir: &Path, name: &str, v: &Value) -> String {
    let p = dir.join(name);
    std::fs::write(&p, v.to_string()).expect("write");
    p.to_string_lossy().into_owned()
}

async fn running(b: &mut Browser) -> (i64, Value) {
    let (s, v) = b.get("/api/v1/config").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    (
        v["version"].as_i64().expect("version"),
        v["document"].clone(),
    )
}

fn route<'a>(doc: &'a Value, id: &str) -> Option<&'a Value> {
    doc["routes"]
        .as_array()?
        .iter()
        .find(|r| r["id"].as_str() == Some(id))
}

#[actix_web::test]
async fn routes_upstreams_and_their_policies_change_one_at_a_time() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-objects");
    // The targets here are on this machine, which only an owner may name:
    // an owner's token with the `settings` scope.
    let w = token(
        &mut b,
        &dir,
        "writer",
        &["read", "config_write", "settings"],
    )
    .await;
    let r = token(&mut b, &dir, "reader", &["read"]).await;

    // An upstream from a file, then listed with its target.
    let next = write(
        &dir,
        "next.json",
        &json!({"tenant": "t", "targets": [{"address": "127.0.0.1:9"}]}),
    );
    let (code, out) = cli(&env, &w, &["upstream", "put", "next", &next]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains("+ /upstreams[id=next]") && out.contains("applied"),
        "{out}"
    );
    let (code, out) = cli(&env, &r, &["upstream", "list"]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("UPSTREAM") && out.contains("next"), "{out}");
    let (code, out) = cli(&env, &r, &["upstream", "show", "next"]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("127.0.0.1:9"), "{out}");

    // A dry run shows the change and applies nothing.
    let (before, _) = running(&mut b).await;
    let (code, out) = cli(
        &env,
        &w,
        &[
            "route",
            "retries",
            "r",
            "--attempts",
            "3",
            "--statuses",
            "502,503",
            "--dry-run",
        ],
    )
    .await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("retry") && out.contains("dry run"), "{out}");
    assert_eq!(running(&mut b).await.0, before);

    // Retries: set, then one field changed while the others stay.
    let (code, out) = cli(
        &env,
        &w,
        &[
            "route",
            "retries",
            "r",
            "--attempts",
            "3",
            "--statuses",
            "502,503",
        ],
    )
    .await;
    assert_eq!(code, Some(0), "{out}");
    let (code, out) = cli(
        &env,
        &w,
        &["route", "retries", "r", "--methods", "get,head"],
    )
    .await;
    assert_eq!(code, Some(0), "{out}");
    let (_, doc) = running(&mut b).await;
    let retry = &route(&doc, "r").expect("r")["retry"];
    assert_eq!(retry["attempts"], 3, "{retry}");
    assert_eq!(retry["statuses"], json!([502, 503]), "{retry}");
    assert_eq!(retry["methods"], json!(["GET", "HEAD"]), "{retry}");
    // The server's validator is the authority on ranges.
    let (code, out) = cli(&env, &w, &["route", "retries", "r", "--attempts", "9"]).await;
    assert_eq!(code, Some(3), "{out}");
    // A change made in between is never overwritten.
    let (now, _) = running(&mut b).await;
    let stale = (now - 1).to_string();
    let (code, out) = cli(
        &env,
        &w,
        &["route", "retries", "r", "--attempts", "2", "--base", &stale],
    )
    .await;
    assert_eq!(code, Some(4), "{out}");

    // Mirroring to the second upstream, then off again.
    let (code, out) = cli(
        &env,
        &w,
        &[
            "route",
            "mirror",
            "r",
            "--upstream",
            "next",
            "--percent",
            "10",
        ],
    )
    .await;
    assert_eq!(code, Some(0), "{out}");
    let (_, doc) = running(&mut b).await;
    let mirror = &route(&doc, "r").expect("r")["mirror"];
    assert_eq!(
        (mirror["upstream"].as_str(), mirror["percent"].as_u64()),
        (Some("next"), Some(10)),
        "{mirror}"
    );
    // The upstream a mirror uses cannot go.
    let (code, out) = cli(&env, &w, &["upstream", "delete", "next", "--yes"]).await;
    assert_eq!(code, Some(3), "{out}");
    for policy in ["mirror", "retries"] {
        let (code, out) = cli(&env, &w, &["route", policy, "r", "--off"]).await;
        assert_eq!(code, Some(0), "{out}");
    }
    let (_, doc) = running(&mut b).await;
    let r_now = route(&doc, "r").expect("r");
    assert!(
        r_now.get("mirror").is_none() && r_now.get("retry").is_none(),
        "{r_now}"
    );

    // A route from a file; a file naming another id is refused.
    let r2 = write(
        &dir,
        "r2.json",
        &json!({"tenant": "t", "listeners": ["web"], "hosts": ["b.test"],
                "action": {"type": "forward", "upstream": "next"}}),
    );
    let (code, out) = cli(&env, &w, &["route", "put", "r2", &r2]).await;
    assert_eq!(code, Some(0), "{out}");
    let (code, out) = cli(&env, &r, &["route", "show", "r2"]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("b.test"), "{out}");
    let other = write(&dir, "other.json", &json!({"id": "zzz", "tenant": "t"}));
    let (code, out) = cli(&env, &w, &["route", "put", "r2", &other]).await;
    assert_eq!(code, Some(2), "{out}");

    // The topology draws both routes down to their targets.
    let (code, out) = cli(&env, &r, &["topology"]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("b.test") && out.contains("next"), "{out}");

    // Deleting asks for --yes; a used upstream stays.
    let (code, out) = cli(&env, &w, &["route", "delete", "r2"]).await;
    assert_eq!(code, Some(2), "{out}");
    let (code, out) = cli(&env, &w, &["route", "delete", "r2", "--yes"]).await;
    assert_eq!(code, Some(0), "{out}");
    let (code, out) = cli(&env, &w, &["upstream", "delete", "u", "--yes"]).await;
    assert_eq!(code, Some(3), "route r uses u: {out}");
    let (code, out) = cli(&env, &w, &["upstream", "delete", "next", "--yes"]).await;
    assert_eq!(code, Some(0), "{out}");
    let (_, doc) = running(&mut b).await;
    assert!(route(&doc, "r2").is_none());
    assert_eq!(doc["upstreams"].as_array().map(Vec::len), Some(1), "{doc}");

    // A read-only token changes nothing.
    let (code, out) = cli(&env, &r, &["route", "retries", "r", "--attempts", "3"]).await;
    assert_eq!(code, Some(6), "{out}");
    let (code, out) = cli(&env, &r, &["route", "show", "nope"]).await;
    assert_eq!(code, Some(1), "{out}");
}

/// `domain add --dry-run` is refused where the real run is (a target on
/// this machine from an owner's token without `settings`, with a message
/// that names the scope), and running the same `domain add` twice records
/// one version, not an empty second one.
#[actix_web::test]
async fn a_domain_dry_run_is_refused_like_the_real_run_and_a_repeat_changes_nothing() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-domain");
    let plain = token(&mut b, &dir, "plain", &["read", "config_write"]).await;
    let full = token(&mut b, &dir, "full", &["read", "config_write", "settings"]).await;
    let add = [
        "domain",
        "add",
        "example.com",
        "--target",
        "127.0.0.1:8080",
        "--no-https",
        "--canonical",
        "none",
        "--tenant",
        "t",
    ];
    let (before, _) = running(&mut b).await;
    let dry: Vec<&str> = add.iter().copied().chain(["--dry-run"]).collect();
    let (code, out) = cli(&env, &plain, &dry).await;
    assert_ne!(
        code,
        Some(0),
        "the dry run passed where the real run fails: {out}"
    );
    assert!(out.contains("lacks the `settings` scope"), "{out}");
    let (code, out) = cli(&env, &plain, &add).await;
    assert_ne!(code, Some(0), "{out}");
    assert_eq!(running(&mut b).await.0, before, "nothing applied");

    let (code, out) = cli(&env, &full, &dry).await;
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(running(&mut b).await.0, before, "a dry run applies nothing");
    let (code, out) = cli(&env, &full, &add).await;
    assert_eq!(code, Some(0), "{out}");
    let (once, _) = running(&mut b).await;
    assert!(once > before && out.contains("applied"), "{out}");
    let (code, out) = cli(&env, &full, &add).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("nothing to change"), "{out}");
    assert_eq!(running(&mut b).await.0, once, "no empty version");
}

#[actix_web::test]
async fn versions_settings_accounts_and_tokens_are_read() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-reads");
    let all = token(&mut b, &dir, "all", &["read", "users", "settings"]).await;

    let (version, _) = running(&mut b).await;
    let (code, out) = cli(&env, &all, &["config", "show", &version.to_string()]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains("\"routes\"") && out.contains("a.test"),
        "{out}"
    );
    let saved = dir.join("v.json");
    let (code, out) = cli(
        &env,
        &all,
        &[
            "config",
            "show",
            &version.to_string(),
            "--output",
            &saved.to_string_lossy(),
        ],
    )
    .await;
    assert_eq!(code, Some(0), "{out}");
    let v: Value = serde_json::from_slice(&std::fs::read(&saved).expect("saved")).expect("json");
    assert!(v["routes"].is_array(), "{v}");
    let (code, out) = cli(&env, &all, &["config", "history"]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("CREATED (UTC)") && out.contains("20"), "{out}");

    let (code, out) = cli(&env, &all, &["settings", "show"]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains("panel version") && out.contains("MODULE"),
        "{out}"
    );
    let (code, out) = cli(&env, &all, &["cache", "stats"]).await;
    assert_eq!(code, Some(0), "{out}");

    let (code, out) = cli(&env, &all, &["security", "users"]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains("o@example.com") && out.contains("owner"),
        "{out}"
    );
    let (code, out) = cli(&env, &all, &["security", "tokens"]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("all") && out.contains("users"), "{out}");
    // A token's secret is never listed.
    let secret = std::fs::read_to_string(&all).expect("token");
    assert!(!out.contains(secret.trim()));

    // A token without the users permission does not see accounts.
    let reader = token(&mut b, &dir, "reader", &["read"]).await;
    let (code, out) = cli(&env, &reader, &["security", "users"]).await;
    assert_eq!(code, Some(6), "{out}");
}

/// `ployrix-gateway <word>` reaches every management word this binary
/// answers (one command name to remember).
#[test]
fn the_proxy_hands_every_management_word_to_the_panel() {
    for w in ployrix_gateway_admin::cli::COMMANDS {
        let h = ployrix_gateway::subcommand::handoff(&[(*w).to_owned(), "x".to_owned()])
            .unwrap_or_else(|| panic!("ployrix-gateway {w} is not handed off"));
        assert_eq!(h.binary, "ployrix-gateway-admin", "{w}");
    }
}

/// Every command `--help` lists is in the command-line reference.
#[test]
fn the_reference_names_every_command() {
    let usage = ployrix_gateway_admin::cli::USAGE;
    let usage = &usage[..usage.find("\nOptions of ").expect("options")];
    let doc = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/admin/CLI.md"),
    )
    .expect("docs/admin/CLI.md");
    for line in usage.lines() {
        // Command lines start with two spaces and a word; continuation
        // lines are indented further.
        let Some(rest) = line.strip_prefix("  ") else {
            continue;
        };
        if rest.starts_with(' ') || !rest.starts_with(|c: char| c.is_ascii_lowercase()) {
            continue;
        }
        let words: Vec<&str> = rest
            .split_whitespace()
            .take_while(|w| w.chars().all(|c| c.is_ascii_lowercase() || c == '|'))
            .collect();
        let (first, subs) = match words.as_slice() {
            [] => continue,
            [one] => (*one, vec![""]),
            [one, two, ..] => (*one, two.split('|').collect()),
        };
        for sub in subs {
            let ok = if sub.is_empty() {
                doc.contains(&format!("`{first}"))
            } else {
                doc.contains(&format!("{first} {sub}"))
                    || doc.contains(&format!("{first} ")) && doc.contains(sub)
            };
            assert!(ok, "`{first} {sub}` is missing from docs/admin/CLI.md");
        }
    }
}

/// A new value for a secret is applied although no text of the two versions
/// that may be shown differs, and one that a reader's export hides is not
/// written over the one in use.
#[actix_web::test]
async fn a_replaced_header_value_is_applied() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-secret");
    let w = token(
        &mut b,
        &dir,
        "writer",
        &["read", "config_write", "settings"],
    )
    .await;
    let read = token(&mut b, &dir, "reader", &["read"]).await;
    let (_, doc) = running(&mut b).await;
    let with = |key: &str| {
        let mut d = doc.clone();
        d["routes"][0]["middlewares"] = json!({"request_headers": {"x-upstream-key": key}});
        d
    };
    let old = write(&dir, "old.json", &with("old-value"));
    let new = write(&dir, "new.json", &with("new-value"));
    let (code, out) = cli(&env, &w, &["config", "apply", &old]).await;
    assert_eq!(code, Some(0), "{out}");
    let (code, out) = cli(&env, &w, &["config", "apply", &old]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("nothing to apply"), "{out}");

    let (code, out) = cli(&env, &w, &["config", "diff", &new]).await;
    assert_eq!(code, Some(5), "{out}");
    assert!(out.contains("another value (a secret, not shown)"), "{out}");
    assert!(!out.contains("-value"), "{out}");
    // One that may only read cannot tell, and says so.
    let (code, out) = cli(&env, &read, &["config", "diff", &new]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("x-upstream-key: not compared"), "{out}");

    let (code, out) = cli(&env, &w, &["config", "apply", &new]).await;
    assert_eq!(code, Some(0), "{out}");
    let key =
        |d: &Value| d["routes"][0]["middlewares"]["request_headers"]["x-upstream-key"].clone();
    assert_eq!(key(&running(&mut b).await.1), "new-value", "{out}");

    let hidden = write(&dir, "hidden.json", &with("(redacted)"));
    let (code, out) = cli(&env, &w, &["config", "apply", &hidden]).await;
    assert_eq!(code, Some(3), "{out}");
    assert!(out.contains("would replace the value in use"), "{out}");
    assert_eq!(key(&running(&mut b).await.1), "new-value");
}

/// The word that readers get for a secret is not taken for the secret where
/// there is none to replace: on a route that is not there, or has another id.
#[actix_web::test]
async fn a_hidden_header_value_is_not_applied_with_a_new_route() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-hidden");
    let w = token(&mut b, &dir, "writer", &["read", "config_write"]).await;
    let read = token(&mut b, &dir, "reader", &["read"]).await;
    let (base, mut doc) = running(&mut b).await;
    doc["routes"][0]["middlewares"] = json!({"request_headers": {"authorization": "Bearer up"}});
    let (s, v) = b
        .put("/api/v1/config", json!({"document": doc, "base": base}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let now = running(&mut b).await;

    let export = dir.join("theirs.json").to_string_lossy().into_owned();
    let (code, out) = cli(&env, &read, &["config", "export", "--output", &export]).await;
    assert_eq!(code, Some(0), "{out}");
    let mut moved: Value =
        serde_json::from_slice(&std::fs::read(&export).expect("export")).expect("JSON");
    moved["routes"][0]["id"] = json!("moved");
    let route = write(&dir, "route.json", &moved["routes"][0]);
    let moved = write(&dir, "moved.json", &moved);
    for args in [
        &["config", "apply", &moved][..],
        &["config", "apply", &moved, "--dry-run"],
        &["route", "put", "moved", &route],
    ] {
        let (code, out) = cli(&env, &w, args).await;
        assert_eq!(code, Some(3), "{args:?}: {out}");
        assert!(
            out.contains("/routes[id=moved]/middlewares/request_headers/authorization")
                && out.contains("would be taken for the value itself"),
            "{out}"
        );
    }
    assert_eq!(running(&mut b).await, now);
}

/// The path of a secret file reads as that word for a token that is no
/// owner's, on both sides: its own export brings nothing to apply.
#[cfg(feature = "ai-gateway")]
#[actix_web::test]
async fn an_export_with_a_hidden_path_is_no_change() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-hidden-path");
    // (An owner's has `settings` too.)
    let w = token(&mut b, &dir, "writer", &["read", "config_write"]).await;
    let key = dir.join("provider.key");
    std::fs::write(&key, "sk-test-key\n").expect("key");
    let provider = json!({"id": "local", "kind": "openai_compatible",
                          "base_url": "http://127.0.0.1:9/secret/v1",
                          "api_key_file": key.to_string_lossy(),
                          "allow_private_addresses": true});
    let (s, v) = b.put("/api/v1/ai-gateway/providers/local", provider).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let now = running(&mut b).await;

    let own = dir.join("own.json").to_string_lossy().into_owned();
    let (code, out) = cli(&env, &w, &["config", "export", "--output", &own]).await;
    assert_eq!(code, Some(0), "{out}");
    let text = std::fs::read_to_string(&own).expect("export");
    assert!(text.contains("(redacted)") && !text.contains("provider.key"));
    for args in [
        &["config", "apply", &own][..],
        &["config", "apply", &own, "--dry-run"],
    ] {
        let (code, out) = cli(&env, &w, args).await;
        assert_eq!(code, Some(0), "{out}");
        assert!(out.contains("nothing to apply"), "{out}");
        assert!(!out.contains("not compared"), "{out}");
    }
    assert_eq!(running(&mut b).await, now);

    // An owner's reads the paths: the word in the file stands for them.
    let full = token(&mut b, &dir, "full", &["read", "config_write", "settings"]).await;
    let (code, out) = cli(&env, &full, &["config", "diff", &own]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("no differences"), "{out}");
    for more in [&[][..], &["--dry-run"]] {
        let args = [&["config", "apply", &own][..], more].concat();
        let (code, out) = cli(&env, &full, &args).await;
        assert_eq!(code, Some(0), "{out}");
        assert!(out.contains("nothing to apply"), "{out}");
    }
    // The other way round, whether a path is the same is for the server to
    // say, and it says that nothing is new.
    let whole = dir.join("whole.json").to_string_lossy().into_owned();
    let (code, out) = cli(&env, &full, &["config", "export", "--output", &whole]).await;
    assert_eq!(code, Some(0), "{out}");
    let text = std::fs::read_to_string(&whole).expect("export");
    assert!(text.contains("provider.key") && !text.contains("(redacted)"));
    let (code, out) = cli(&env, &w, &["config", "diff", &whole]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("api_key_file: not compared"), "{out}");
    assert!(!out.contains("provider.key"), "{out}");
    let (code, out) = cli(&env, &w, &["config", "apply", &whole]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains("nothing to change: version") && !out.contains("applied"),
        "{out}"
    );
    let (code, out) = cli(&env, &w, &["config", "apply", &whole, "--json"]).await;
    assert_eq!(code, Some(0), "{out}");
    let said: Value = serde_json::from_str(&out).expect("JSON");
    assert_eq!(
        (&said["changes"], &said["unchanged"]),
        (&json!(0), &json!(true))
    );
    assert_eq!(running(&mut b).await, now);
    // Another path is one, and nobody but an owner may set it.
    let other = text.replace("provider.key", "other.key");
    let other = write(&dir, "other.json", &serde_json::from_str(&other).unwrap());
    let (code, out) = cli(&env, &full, &["config", "diff", &other]).await;
    assert_eq!(code, Some(5), "{out}");
    let (code, out) = cli(&env, &w, &["config", "apply", &other]).await;
    assert_ne!(code, Some(0), "{out}");
    assert_eq!(running(&mut b).await, now);
}

/// `--dry-run` never carries a command out: one that has none says so.
#[actix_web::test]
async fn a_dry_run_is_refused_where_there_is_none() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-dry");
    let w = token(&mut b, &dir, "writer", &["read", "config_write"]).await;
    let set = write(
        &dir,
        "set.json",
        &json!({"description": "gzip", "middlewares": {"compress": true}}),
    );
    let sets = |v: &Value| v["sets"].as_array().map_or(0, Vec::len);
    let (code, out) = cli(&env, &w, &["middleware", "save", "gzip", &set, "--dry-run"]).await;
    assert_eq!(code, Some(2), "{out}");
    assert!(out.contains("middleware save has no --dry-run"), "{out}");
    assert_eq!(sets(&b.get("/api/v1/middleware-sets").await.1), 0, "{out}");

    let (code, out) = cli(&env, &w, &["middleware", "save", "gzip", &set]).await;
    assert_eq!(code, Some(0), "{out}");
    for line in [
        "middleware delete gzip --yes",
        "certificate prune",
        "certificate renew shop",
        "node sync",
        "site upload shop site.zip",
        "site delete shop --yes",
        "cache purge --tenant t --all --yes",
    ] {
        let mut args: Vec<&str> = line.split(' ').collect();
        args.push("--dry-run");
        let (code, out) = cli(&env, &w, &args).await;
        assert_eq!(code, Some(2), "{line}: {out}");
        assert!(out.contains("nothing was done"), "{line}: {out}");
    }
    assert_eq!(sets(&b.get("/api/v1/middleware-sets").await.1), 1);
}

/// The job that checks a pull request has a token that may only read. It gets
/// the validation and the differences, and is told what nobody checked.
#[actix_web::test]
async fn a_pull_request_is_checked_with_a_token_that_only_reads() {
    const SENTENCE: &str = "the permissions of the real apply were not checked";
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-gitops");
    let read = token(&mut b, &dir, "reader", &["read"]).await;
    let write_too = token(&mut b, &dir, "writer", &["read", "config_write"]).await;
    let (version, doc) = running(&mut b).await;

    let mut next = doc.clone();
    next["routes"][0]["middlewares"] = json!({"compress": true});
    let file = write(&dir, "gateway.json", &next);
    let (code, out) = cli(&env, &read, &["config", "validate", &file]).await;
    assert_eq!(code, Some(0), "{out}");
    let (code, out) = cli(&env, &read, &["config", "apply", &file, "--dry-run"]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains("+ /routes[id=r]/middlewares") && out.contains("dry run: nothing applied"),
        "{out}"
    );
    assert!(out.contains(SENTENCE), "{out}");
    let args = ["config", "apply", &file, "--dry-run", "--json"];
    let (code, out) = cli(&env, &read, &args).await;
    assert_eq!(code, Some(0), "{out}");
    let v: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
    assert_eq!(v["permissions_checked"], false, "{v}");
    assert_eq!(v["changes"][0]["path"], "/routes[id=r]/middlewares", "{v}");
    // Reading is all it may do.
    let (code, out) = cli(&env, &read, &["config", "apply", &file]).await;
    assert_eq!(code, Some(6), "{out}");
    // What is wrong with the file, or with what it was made from, is found.
    let mut bad = next.clone();
    bad["routes"][0]["action"]["upstream"] = json!("nowhere");
    let bad = write(&dir, "bad.json", &bad);
    let (code, out) = cli(&env, &read, &["config", "apply", &bad, "--dry-run"]).await;
    assert_eq!(code, Some(3), "{out}");
    let other = (version + 1).to_string();
    let args = ["config", "apply", &file, "--dry-run", "--base", &other];
    let (code, out) = cli(&env, &read, &args).await;
    assert_eq!(code, Some(4), "{out}");

    // One that may apply is told what the apply itself would say.
    let (code, out) = cli(&env, &write_too, &["config", "apply", &file, "--dry-run"]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(!out.contains(SENTENCE), "{out}");
    let args = ["config", "apply", &file, "--dry-run", "--json"];
    let (_, out) = cli(&env, &write_too, &args).await;
    let v: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
    assert_eq!(v["permissions_checked"], true, "{v}");
    // Another port of this machine: an owner's to allow.
    next["upstreams"][0]["targets"] = json!([{"address": "127.0.0.1:10"}]);
    let owners = write(&dir, "owners.json", &next);
    let (code, out) = cli(&env, &write_too, &["config", "apply", &owners, "--dry-run"]).await;
    assert_eq!(code, Some(6), "{out}");
    assert_eq!(running(&mut b).await.0, version, "nothing was applied");
}

/// A dry run changes nothing, so it cannot find a port that is taken. It says
/// that this is open, whoever asks, and in every command that has one.
#[actix_web::test]
async fn a_dry_run_names_what_only_the_apply_finds_out() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-open");
    let read = token(&mut b, &dir, "reader", &["read"]).await;
    let all = ["read", "config_write", "settings"];
    let full = token(&mut b, &dir, "full", &all).await;
    let (version, doc) = running(&mut b).await;
    let taken = std::net::TcpListener::bind("127.0.0.1:0").expect("port");
    let mut next = doc.clone();
    next["listeners"].as_array_mut().expect("list").push(json!({
        "name": "taken", "protocol": "http",
        "address": taken.local_addr().expect("address").to_string()}));
    let file = write(&dir, "taken.json", &next);
    let (code, out) = cli(&env, &full, &["config", "apply", &file]).await;
    assert_eq!(code, Some(3), "{out}");

    let up = json!({"tenant": "t", "targets": [{"address": "10.0.0.5:80"}]});
    let up = write(&dir, "up.json", &up);
    let first = version.to_string();
    let put = ["upstream", "put", "spare", &up];
    let (code, out) = cli(&env, &full, &put).await;
    assert_eq!(code, Some(0), "{out}");
    let shop = ["--target", "10.0.0.6:80", "--no-https"];
    let shop = [&["domain", "add", "shop.test"][..], &shop].concat();
    for (token, args) in [
        (&full, &["config", "apply", &file][..]),
        (&read, &["config", "apply", &file]),
        (&full, &["config", "rollback", &first]),
        (&read, &["config", "rollback", &first]),
        (&full, &["route", "retries", "r", "--attempts", "2"]),
        (&full, &["upstream", "delete", "spare"]),
        (&full, &shop),
        (&full, &["app", "setup", "r", "node"]),
    ] {
        let dry = [args, &["--dry-run"]].concat();
        let (code, out) = cli(&env, token, &dry).await;
        assert_eq!(code, Some(0), "{args:?}: {out}");
        assert!(out.contains("nothing applied"), "{args:?}: {out}");
        assert!(out.contains("a port may be in use"), "{args:?}: {out}");
        let (code, out) = cli(&env, token, &[&dry[..], &["--json"]].concat()).await;
        assert_eq!(code, Some(0), "{args:?}: {out}");
        let v: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
        assert_eq!(v["applied"], false, "{args:?}: {v}");
        assert_eq!(v["permissions_checked"], token == &full, "{args:?}: {v}");
        let open = v["not_checked"].as_array().expect("a list");
        assert!(open.contains(&json!("gateway_activation")), "{args:?}: {v}");
        assert_eq!(open.contains(&json!("permissions")), token == &read);
        assert!(v["warnings"].is_array(), "{args:?}: {v}");
    }
}

/// A script reads the same fields when a dry run finds nothing to do.
#[actix_web::test]
async fn a_dry_run_without_differences_has_the_same_fields() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-same");
    let read = token(&mut b, &dir, "reader", &["read"]).await;
    let full = token(&mut b, &dir, "full", &["read", "config_write"]).await;
    let (version, doc) = running(&mut b).await;
    let same = write(&dir, "same.json", &doc);
    let version = version.to_string();
    for token in [&read, &full] {
        for args in [
            ["config", "apply", &same, "--dry-run"],
            ["config", "rollback", &version, "--dry-run"],
        ] {
            let (code, out) = cli(&env, token, &args).await;
            assert_eq!(code, Some(0), "{args:?}: {out}");
            assert_eq!(out, "no differences\nnothing to apply\n", "{args:?}");
            let (code, out) = cli(&env, token, &[&args[..], &["--json"]].concat()).await;
            assert_eq!(code, Some(0), "{args:?}: {out}");
            let v: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
            assert_eq!(v["applied"], false, "{args:?}: {v}");
            // Nothing is left to ask for.
            assert_eq!(v["permissions_checked"], true, "{args:?}: {v}");
            assert_eq!(v["not_checked"], json!([]), "{args:?}: {v}");
        }
    }

    // The commands for one thing at a time answer the same way.
    let up = json!({"tenant": "t", "targets": [{"address": "10.0.0.5:80"}]});
    let up = write(&dir, "up.json", &up);
    let shop = ["domain", "add", "shop.test", "--target", "10.0.0.6:80"];
    for args in [
        &["upstream", "put", "spare", &up][..],
        &[&shop[..], &["--no-https"]].concat(),
    ] {
        let (code, out) = cli(&env, &full, args).await;
        assert_eq!(code, Some(0), "{args:?}: {out}");
        let dry = [args, &["--dry-run", "--json"]].concat();
        let (code, out) = cli(&env, &full, &dry).await;
        assert_eq!(code, Some(0), "{args:?}: {out}");
        let v: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
        assert_eq!(v["applied"], false, "{args:?}: {v}");
        assert_eq!(v["permissions_checked"], true, "{args:?}: {v}");
        assert_eq!(v["not_checked"], json!([]), "{args:?}: {v}");
    }
}

/// In an export of a token that only reads a word stands for each secret.
/// The check of the pull request finds it, with the same token too, and so
/// does an apply where it would be the value of something new.
#[actix_web::test]
async fn a_word_for_a_secret_is_refused_in_a_file() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-word");
    let read = token(&mut b, &dir, "reader", &["read"]).await;
    let full = token(&mut b, &dir, "full", &["read", "config_write"]).await;
    let (_, doc) = running(&mut b).await;
    let key = json!({"request_headers": {"x-upstream-key": "s3cret"}});
    let mut next = doc.clone();
    next["routes"][0]["middlewares"] = key.clone();
    let file = write(&dir, "key.json", &next);
    let (code, out) = cli(&env, &full, &["config", "apply", &file]).await;
    assert_eq!(code, Some(0), "{out}");
    let (version, _) = running(&mut b).await;

    let exported = dir.join("gateway.json").to_string_lossy().into_owned();
    let args = ["config", "export", "--output", &exported];
    let (code, out) = cli(&env, &read, &args).await;
    assert_eq!(code, Some(0), "{out}");
    let seen = std::fs::read_to_string(&exported).expect("export");
    let mut seen: Value = serde_json::from_str(&seen).expect("JSON");
    seen["routes"][0]["middlewares"]["compress"] = json!(true);
    let edited = write(&dir, "edited.json", &seen);
    // On a route that is not there yet nothing would be replaced.
    let mut added = next.clone();
    let mut route = doc["routes"][0].clone();
    route["id"] = json!("new");
    route["hosts"] = json!(["new.test"]);
    route["middlewares"] = json!({"request_headers": {"x-upstream-key": "(redacted)"}});
    added["routes"].as_array_mut().expect("list").push(route);
    let added = write(&dir, "added.json", &added);
    for (file, id) in [(&edited, "r"), (&added, "new")] {
        let at = format!("/routes[id={id}]/middlewares/request_headers/x-upstream-key");
        for token in [&read, &full] {
            for args in [
                &["config", "validate", file][..],
                &["config", "apply", file, "--dry-run"],
                &["config", "apply", file],
            ] {
                let (code, out) = cli(&env, token, args).await;
                assert_eq!(code, Some(3), "{args:?}: {out}");
                assert!(out.contains(&at), "{args:?}: {out}");
            }
        }
    }
    assert_eq!(running(&mut b).await.0, version, "nothing was applied");

    // Elsewhere the word is a text like any other.
    next["routes"][0]["middlewares"] = key;
    next["routes"][0]["middlewares"]["response_headers"] = json!({"x-key": "(redacted)"});
    let text = write(&dir, "text.json", &next);
    let args = ["config", "apply", &text, "--dry-run"];
    let (code, out) = cli(&env, &full, &args).await;
    assert_eq!(code, Some(0), "{out}");
}

/// A version may be one that this panel would not take any more. A token
/// that only reads is told so as well; what it does not see is no mistake.
#[actix_web::test]
async fn a_rollback_dry_run_validates_the_version() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-rollback-valid");
    let read = token(&mut b, &dir, "reader", &["read"]).await;
    let all = ["read", "config_write", "settings"];
    let full = token(&mut b, &dir, "full", &all).await;
    let (_, doc) = running(&mut b).await;
    let mut fine = doc.clone();
    fine["routes"][0]["middlewares"] = json!({
        "basic_auth": [{"username": "u",
                        "hash": "$2b$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"}],
        "request_headers": {"host": "app.test", "x-key": "s3cret"}});
    fine["blocklist"] = json!({"sources": ["https://lists.test/a?key=1",
                                           "https://lists.test/a?key=2"]});
    let hash = format!("sha256:{}", "0a".repeat(32));
    fine["api_gateway"] = json!({
        "consumers": [{"id": "c", "name": "c",
                       "api_keys": [{"id": "0123456789abcdef", "hash": hash}]}],
        "introspection_providers": [{
            "id": "sso", "introspection_url": "https://sso.test/introspect",
            "client_id": "gateway", "client_secret_file": dir.join("sso"),
            "accept_any_audience": true}]});
    let mut broken = fine.clone();
    broken["routes"][0]["action"]["upstream"] = json!("nowhere");
    for (document, want) in [(fine, 0), (broken, 3)] {
        let id: i64 = sqlx::query_scalar("INSERT INTO config_versions (document, author, note, created_at, applied) VALUES (?, 'owner', '', 1, 0) RETURNING id")
            .bind(document.to_string())
            .fetch_one(&env.state.store.pool)
            .await
            .expect("stored");
        let id = id.to_string();
        for token in [&read, &full] {
            let args = ["config", "rollback", &id, "--dry-run"];
            let (code, out) = cli(&env, token, &args).await;
            assert_eq!(code, Some(want), "{out}");
            if want == 3 {
                assert!(out.contains("nowhere"), "{out}");
                for hidden in ["middlewares", "blocklist", "api_gateway"] {
                    assert!(!out.contains(hidden), "{out}");
                }
            }
        }
    }
}

/// Labels are printed to be pasted: as the panel built them, line by line.
#[actix_web::test]
async fn labels_to_paste_keep_their_lines() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-labels");
    let read = token(&mut b, &dir, "reader", &["read"]).await;
    let labels = ["container", "labels", "a.test", "--port", "8080"];
    let (code, out) = cli(&env, &read, &[&labels[..], &["--json"]].concat()).await;
    assert_eq!(code, Some(0), "{out}");
    let built: Value = serde_json::from_str(&out).expect("json");
    for (format, field) in [("compose", "compose"), ("docker-run", "docker_run")] {
        let args = [&labels[..], &["--format", format]].concat();
        let (code, out) = cli(&env, &read, &args).await;
        assert_eq!(code, Some(0), "{out}");
        let text = built[field].as_str().expect("text");
        assert!(text.lines().count() > 2, "{text}");
        assert_eq!(out, format!("{text}\n"), "{format}");
    }
}

/// The dry run of a rollback is refused where the rollback is, and still
/// shows the differences to a token that may only read.
#[actix_web::test]
async fn a_rollback_dry_run_is_refused_like_the_rollback() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-rollback");
    let read = token(&mut b, &dir, "reader", &["read"]).await;
    let plain = token(&mut b, &dir, "plain", &["read", "config_write"]).await;
    let all = ["read", "config_write", "settings"];
    let full = token(&mut b, &dir, "full", &all).await;
    let (first, _) = running(&mut b).await;
    let up = write(
        &dir,
        "u.json",
        &json!({"tenant": "t", "targets": [{"address": "10.0.0.5:80"}]}),
    );
    let (code, out) = cli(&env, &full, &["upstream", "put", "u", &up]).await;
    assert_eq!(code, Some(0), "{out}");
    let (second, _) = running(&mut b).await;

    // The first version sends traffic to this machine: an owner's to allow.
    let first = first.to_string();
    let back = ["config", "rollback", &first];
    let (code, out) = cli(&env, &plain, &[&back[..], &["--yes"]].concat()).await;
    assert_eq!(code, Some(6), "{out}");
    let (code, out) = cli(&env, &plain, &[&back[..], &["--dry-run"]].concat()).await;
    assert_eq!(code, Some(6), "passed where the rollback is refused: {out}");
    let (code, out) = cli(&env, &full, &[&back[..], &["--dry-run"]].concat()).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains("127.0.0.1:9") && out.contains("dry run: nothing applied"),
        "{out}"
    );
    let (code, out) = cli(&env, &read, &[&back[..], &["--dry-run"]].concat()).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains("127.0.0.1:9") && out.contains("were not checked"),
        "{out}"
    );
    // It is meant for a version that does not run any more.
    for more in ["--yes", "--dry-run", "--json"] {
        let args = [&back[..], &["--base", &first, more]].concat();
        let (code, out) = cli(&env, &full, &args).await;
        assert_eq!(code, Some(4), "{more}: {out}");
        assert!(
            out.contains(&format!("is version {second}, not {first}")),
            "{out}"
        );
    }
    assert_eq!(running(&mut b).await.0, second, "nothing was applied");
    let now = second.to_string();
    let args = [&back[..], &["--base", &now, "--yes"]].concat();
    let (code, out) = cli(&env, &full, &args).await;
    assert_eq!(code, Some(0), "{out}");
}

/// With `--json` a script gets JSON for every answer: for a mistake in the
/// command, a delete and a written file too.
#[actix_web::test]
async fn every_answer_is_json_when_it_is_asked_for() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-json");
    let w = token(&mut b, &dir, "writer", &["read", "config_write"]).await;
    let set = write(
        &dir,
        "set.json",
        &json!({"middlewares": {"compress": true}}),
    );
    let (code, out) = cli(&env, &w, &["middleware", "save", "gzip", &set]).await;
    assert_eq!(code, Some(0), "{out}");
    let version = running(&mut b).await.0.to_string();
    let file = |name: &str| dir.join(name).to_string_lossy().into_owned();
    let (shown, exported) = (file("shown.json"), file("exported.json"));

    let mut silent = Vec::new();
    for (args, want) in [
        (&["route", "list", "--no-such-option"][..], 2),
        (&["route", "list", "--base", "last"], 2),
        (&["route", "lst"], 2),
        (&["middleware", "delete", "gzip", "--yes"], 0),
        (&["config", "show", &version, "--output", &shown], 0),
        (&["config", "export", "--output", &exported], 0),
    ] {
        let (code, out) = cli(&env, &w, &[args, &["--json"]].concat()).await;
        assert_eq!(code, Some(want), "{args:?}: {out}");
        // (All of it: nothing beside it on either output.)
        match serde_json::from_str::<Value>(&out) {
            Ok(v) if want == 0 => assert_eq!(v["ok"], true, "{args:?}: {v}"),
            Ok(v) => {
                assert_eq!((&v["ok"], &v["exit"]), (&json!(false), &json!(want)));
                assert!(v["error"].is_string(), "{args:?}: {v}");
            }
            Err(_) => silent.push(format!("{args:?}: {out:?}")),
        }
    }
    assert!(silent.is_empty(), "no JSON for {silent:#?}");
    assert!(dir.join("shown.json").exists() && dir.join("exported.json").exists());

    // Without --yes nothing is rolled back, and the answer says so.
    let (code, out) = cli(&env, &w, &["config", "rollback", &version, "--json"]).await;
    assert_eq!(code, Some(0), "{out}");
    let v: Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["applied"], false, "{v}");
}

/// A script that imports hears what was not converted, before and after.
#[actix_web::test]
async fn an_import_tells_a_script_what_it_left_out() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-import");
    let w = token(&mut b, &dir, "writer", &["read", "config_write"]).await;
    let conf = dir.join("site.conf");
    std::fs::write(
        &conf,
        "server { listen 80; server_name cli.test; \
         location / { proxy_pass http://10.0.0.5:80; } if ($x) { set $y 1; } }",
    )
    .expect("conf");
    let conf = conf.to_string_lossy();
    for more in [&["--json", "--dry-run"][..], &["--json"]] {
        let (code, out) = cli(&env, &w, &[&["migrate", "nginx", &conf], more].concat()).await;
        assert_eq!(code, Some(0), "{out}");
        let v: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
        let left = v["report"]["not_converted"].to_string();
        assert!(left.contains("if ($x)"), "{more:?}: {v}");
    }
    // Only an import has a report.
    let add = [
        "domain",
        "add",
        "b.test",
        "--target",
        "10.0.0.6:80",
        "--no-https",
    ];
    let (code, out) = cli(&env, &w, &[&add[..], &["--json"]].concat()).await;
    assert_eq!(code, Some(0), "{out}");
    let v: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
    assert!(v.get("report").is_none(), "{v}");
}

/// Text of a document cannot drive the terminal by way of an answer.
#[actix_web::test]
async fn answers_hold_no_control_characters_of_a_document() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-escapes");
    let w = token(
        &mut b,
        &dir,
        "writer",
        &["read", "config_write", "settings"],
    )
    .await;
    let (_, doc) = running(&mut b).await;
    let mut r = route(&doc, "r").expect("r").clone();
    // A C1 control sequence introducer, and a text that runs backwards.
    let page = "<p>\u{9b}31m \u{202e}gnp.exe</p>";
    r["middlewares"] = json!({"errors": {"pages": {"404": page}}});
    let file = write(&dir, "r.json", &r);
    let (code, out) = cli(&env, &w, &["route", "put", "r", &file, "--json"]).await;
    assert_eq!(code, Some(0), "{out}");
    let v: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
    assert!(v["changes"].to_string().contains(page), "{v}");
    assert!(!out.contains(['\u{9b}', '\u{202e}']), "{out:?}");

    // The plan of a command lists what it changes in the same way.
    let set = write(
        &dir,
        "set.json",
        &json!({"middlewares": {"errors": {"pages": {"500": page}}}}),
    );
    let (code, out) = cli(&env, &w, &["middleware", "save", "pages", &set]).await;
    assert_eq!(code, Some(0), "{out}");
    let args = ["middleware", "apply", "pages", "r", "--dry-run", "--json"];
    let (code, out) = cli(&env, &w, &args).await;
    assert_eq!(code, Some(0), "{out}");
    let v: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
    assert!(v["changes"].to_string().contains(page), "{v}");
    assert!(!out.contains(['\u{9b}', '\u{202e}']), "{out:?}");

    // The keys of a file that is not valid: where only a rule is broken they
    // are in the paths, else in the sentence that says what does not fit.
    let (_, doc) = running(&mut b).await;
    for (at, ends) in [("/routes/0/middlewares/errors/pages", 5), ("/routes/0", 3)] {
        let mut odd = doc.clone();
        odd.pointer_mut(at).expect(at)["\u{1b}[2J"] = json!("x");
        let file = write(&dir, "odd.json", &odd);
        let (code, out) = cli(&env, &w, &["config", "diff", &file]).await;
        assert_eq!(code, Some(ends), "{at}: {out}");
        assert!(out.contains("[2J") && !out.contains('\u{1b}'), "{out:?}");
    }
}

/// What is shown is what the document holds, whatever its text: it can be
/// put back.
#[actix_web::test]
async fn a_route_and_a_version_are_shown_as_they_are() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-show");
    let w = token(
        &mut b,
        &dir,
        "writer",
        &["read", "config_write", "settings"],
    )
    .await;
    let (_, doc) = running(&mut b).await;
    let mut r = route(&doc, "r").expect("r").clone();
    // A long line, and the joiner that Persian words are written with.
    let page = format!(
        "<p>\u{0645}\u{06cc}\u{200c}\u{062e} {}</p>",
        "x".repeat(3_000)
    );
    r["middlewares"] = json!({"errors": {"pages": {"404": page}}});
    let file = write(&dir, "r.json", &r);
    let (code, out) = cli(&env, &w, &["route", "put", "r", &file]).await;
    assert_eq!(code, Some(0), "{out}");
    let (version, doc) = running(&mut b).await;

    let (code, out) = cli(&env, &w, &["route", "show", "r"]).await;
    assert_eq!(code, Some(0), "{out}");
    let v: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
    assert_eq!(v["middlewares"]["errors"]["pages"]["404"], page.as_str());
    assert!(!out.contains('\u{200c}'), "a character without width");
    let (code, out) = cli(&env, &w, &["config", "show", &version.to_string()]).await;
    assert_eq!(code, Some(0), "{out}");
    let v: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
    assert_eq!(v, doc);
}

/// The list says what a route does and for which paths, as the topology and
/// the terminal do.
#[actix_web::test]
async fn the_route_list_says_where_a_domain_leads() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-routes");
    let w = token(&mut b, &dir, "writer", &["read", "config_write"]).await;
    for args in [
        ["old.test", "--redirect-to", "https://new.test"],
        ["shop.test", "--target", "10.0.0.5:80"],
    ] {
        let args = [&["domain", "add"], &args[..], &["--no-https"]].concat();
        let (code, out) = cli(&env, &w, &args).await;
        assert_eq!(code, Some(0), "{out}");
    }
    for (id, more) in [
        ("words", json!({"path_regex": "^/[a-z]+$"})),
        (
            "health",
            json!({"path_prefix": "/health", "path_exact": true}),
        ),
        (
            "moved",
            json!({"path_prefix": "/moved", "action": {"type": "redirect", "to": "https://b.test/"}}),
        ),
    ] {
        let mut r = json!({"tenant": "t", "listeners": ["web"], "hosts": ["c.test"],
                           "action": {"type": "respond", "status": 204}});
        for (k, v) in more.as_object().expect("fields") {
            r[k] = v.clone();
        }
        let file = write(&dir, id, &r);
        let (code, out) = cli(&env, &w, &["route", "put", id, &file]).await;
        assert_eq!(code, Some(0), "{out}");
    }
    let (code, list) = cli(&env, &w, &["route", "list"]).await;
    assert_eq!(code, Some(0), "{list}");
    let line = |id: &str| {
        let mut lines = list.lines();
        lines
            .find(|l| l.split(' ').next() == Some(id))
            .unwrap_or_else(|| panic!("{id} is not in {list}"))
    };
    for (id, path, does) in [
        ("domain-old-test", "/", "redirect 308 → https://new.test"),
        ("domain-shop-test", "/", "forward → domain-shop-test"),
        (
            "domain-shop-test-alias",
            "/",
            "redirect 308 → http://shop.test",
        ),
        ("words", "/ ~ ^/[a-z]+$", "respond"),
        ("health", "/health (exact)", "respond"),
        ("moved", "/moved", "redirect 302 → https://b.test/"),
    ] {
        let line = line(id);
        assert!(line.ends_with(&format!(" {does}")), "{id}: {list}");
        assert!(line.contains(&format!(" {path} ")), "{id}: {list}");
    }
}

/// The command line as somebody types it: the panel's address and the token,
/// if there is one, are in the environment.
async fn typed(panel: SocketAddr, token: Option<&Path>, args: &[&str]) -> (Option<i32>, String) {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_ployrix-gateway-admin"));
    cmd.args(args)
        .env("PLOYRIX_GATEWAY_URL", format!("http://{panel}"))
        .env_remove("PLOYRIX_GATEWAY_TOKEN")
        .env_remove("PLOYRIX_GATEWAY_TOKEN_FILE");
    if let Some(token) = token {
        cmd.env("PLOYRIX_GATEWAY_TOKEN_FILE", token);
    }
    let run = tokio::task::spawn_blocking(move || crate::cli_output(&mut cmd));
    let o = run.await.expect("join");
    let [said, wrong] = [&o.stdout, &o.stderr].map(|b| String::from_utf8_lossy(b));
    (o.status.code(), format!("{said}{wrong}"))
}

/// A path is a page of one site: without the site's name nothing is sent.
#[actix_web::test]
async fn a_page_is_purged_with_the_name_of_its_site() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-purge");
    let w = token(&mut b, &dir, "writer", &["read", "config_write"]).await;
    let page = ["cache", "purge", "--tenant", "t", "--url", "/blog/post"];
    let (code, out) = typed(env.addr, Some(&w), &[&page[..], &["--soft"]].concat()).await;
    assert_eq!(code, Some(2), "{out}");
    assert!(out.contains("add --host <name>"), "{out}");
    let (_, audit) = b.get("/api/v1/audit").await;
    assert!(!audit.to_string().contains("cache.purge"), "{audit}");
    let named = [&page[..], &["--soft", "--host", "a.test"]].concat();
    let (code, out) = typed(env.addr, Some(&w), &named).await;
    assert_eq!(code, Some(0), "{out}");
    let (_, audit) = b.get("/api/v1/audit").await;
    assert!(audit.to_string().contains("cache.purged"), "{audit}");

    // `--url` is the panel's address too. Where that goes is said, and it
    // is right.
    let panel = format!("http://{}", env.addr);
    let both = [&page[..], &["--host", "a.test", "--all"]].concat();
    let (code, out) = typed(env.addr, Some(&w), &both).await;
    assert_eq!(code, Some(2), "{out}");
    assert!(
        out.contains("put the panel's --url before `purge`, or set PLOYRIX_GATEWAY_URL"),
        "{out}"
    );
    let before = ["cache", "--url", &panel];
    let there = [&before[..], &page[1..], &["--host", "a.test"]].concat();
    let nowhere = SocketAddr::from(([127, 0, 0, 1], 9));
    let (code, out) = typed(nowhere, Some(&w), &there).await;
    assert_eq!(code, Some(0), "{out}");
}

/// Somebody without a token learns what is wrong with the command, not that
/// it needs a token.
#[actix_web::test]
async fn a_mistake_is_named_without_a_token_too() {
    let nowhere = SocketAddr::from(([127, 0, 0, 1], 9));
    for (line, says) in [
        ("domain ad shop.example", "there is no `domain ad`"),
        ("domain add shop.example", "say where the domain leads"),
        ("route", "`route` alone does nothing"),
        ("rollout set app 150 --canary a:80", "from 0 to 100"),
        ("config rollback latest", "give a version number"),
        (
            "cache purge --tenant me --url /blog/post",
            "add --host <name>",
        ),
        ("route delete shop", "--yes"),
        // The word is wrong here, not the options behind it.
        ("rote list", "there is no such command"),
        ("rote list --json", "there is no such command"),
        ("rote --data-dir /srv list", "there is no such command"),
    ] {
        let args: Vec<&str> = line.split(' ').collect();
        let (code, out) = typed(nowhere, None, &args).await;
        assert_eq!(code, Some(2), "{line}: {out}");
        assert!(out.contains(says), "{line}: {out}");
        assert!(!out.contains("no API token"), "{line}: {out}");
        let json = serde_json::from_str::<Value>(&out).is_ok();
        assert_eq!(json, line.contains("--json"), "{line}: {out}");
    }
    for line in [
        "status",
        "domain add shop.example --target 3000",
        "cache purge --tenant me --all --yes",
        "topology --json",
    ] {
        let args: Vec<&str> = line.split(' ').collect();
        let (code, out) = typed(nowhere, None, &args).await;
        assert_eq!(code, Some(1), "{line}: {out}");
        assert!(out.contains("no API token"), "{line}: {out}");
    }
}

/// `user` works on the panel's own files: it takes no token, no address and
/// no `--json`, and its help does not promise them.
#[actix_web::test]
async fn the_help_of_a_command_has_only_its_own_options() {
    let nowhere = SocketAddr::from(([127, 0, 0, 1], 9));
    for line in ["user", "backup", "node add", "node renew"] {
        let args: Vec<&str> = line.split(' ').chain(["--help"]).collect();
        let (code, out) = typed(nowhere, None, &args).await;
        assert_eq!(code, Some(0), "{line}: {out}");
        assert!(out.contains(&format!("  {}", args[0])), "{line}: {out}");
        for other in ["--token-file", "--url", "--json"] {
            // (`--gateway-token-file` is one of `node add`.)
            let promised = out.split_whitespace().any(|w| w == other);
            assert!(!promised, "{line}: {other} in {out}");
        }
        let (code, out) = typed(nowhere, None, &[&args[..1], &["--json"]].concat()).await;
        assert_eq!(code, Some(2), "{line}: {out}");
    }
    let (_, out) = typed(nowhere, None, &["route", "--help"]).await;
    assert!(out.contains("--json  "), "{out}");
}

/// What is said about a mistake ends in the logs of a pipeline. These are
/// mistakes that come easily: the variable for the token is given as the file,
/// or an option is written as another tool takes it.
#[actix_web::test]
async fn a_secret_in_the_wrong_place_is_not_repeated() {
    use std::{fs::Permissions, os::unix::fs::PermissionsExt as _};
    let nowhere = SocketAddr::from(([127, 0, 0, 1], 9));
    let token = format!("pgw_{}", "s3cret".repeat(8));
    let local = "http://me:s3cret@127.0.0.1:9901";
    let given = tmpdir("cli-secret-place").join("token");
    std::fs::write(&given, "abc").expect("token");
    std::fs::set_permissions(&given, Permissions::from_mode(0o600)).expect("chmod");
    for (args, says) in [
        (
            &["status", "--token-file", &token][..],
            "PLOYRIX_GATEWAY_TOKEN",
        ),
        (&["status", "-token=s3cret"], "--token-file"),
        (&["status", "-token", "s3cret"], "--token-file"),
        (&["status", "-t=s3cret"], "unknown option -t=…"),
        (
            &["status", "--url", "https://panel.example/?token=s3cret"],
            "https://panel.example/?…: give only scheme",
        ),
        (
            &["domain", "https://me:s3cret@shop.example"],
            "there is no `domain https://***@shop.example`",
        ),
        (&["doctor", "-token=s3cret"], "unknown option -token=…"),
        (
            &["doctor", "https://me:s3cret@shop.example"],
            "unknown argument https://***@shop.example",
        ),
        (
            &["doctor", "--domain", "https://me:s3cret@shop.example"],
            "--domain https://***@shop.example",
        ),
        (&["doctor", "--gateway-admin", local], "use addr:port"),
    ] {
        for json in [&[][..], &["--json"]] {
            let args = [args, json].concat();
            let (code, out) = typed(nowhere, Some(&given), &args).await;
            assert!(matches!(code, Some(1..=3)), "{args:?}: {code:?}");
            assert!(out.contains(says), "{args:?}: {out}");
            assert!(!out.contains("s3cret"), "{args:?}: {out}");
        }
    }
    // The same mistake with the variables.
    let (code, out) = typed(nowhere, Some(Path::new(&token)), &["status"]).await;
    assert_eq!(code, Some(1), "{out}");
    assert!(!out.contains("s3cret"), "{out}");
}

/// A file is checked in a pipeline, whose log many can read. A password that
/// stands in the wrong place of it is not in the answer, and the place is.
#[actix_web::test]
async fn a_password_in_the_wrong_place_of_a_file_is_not_repeated() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-wrong-place");
    let read = token(&mut b, &dir, "reader", &["read"]).await;
    let (_, doc) = running(&mut b).await;
    let with = |list: &str, key: &str, v: Value| {
        let mut d = doc.clone();
        d[list][0][key] = v;
        write(&dir, "gateway.json", &d)
    };
    for (list, key, wrong, place) in [
        (
            "routes",
            "middlewares",
            json!({"basic_auth": ["u:s3cret"]}),
            "in routes[0].middlewares.basic_auth[0]",
        ),
        (
            "routes",
            "middlewares",
            json!({"basic_auth": [{"username": "u", "password": "s3cret"}]}),
            "in routes[0].middlewares.basic_auth[0].password",
        ),
        (
            "routes",
            "middlewares",
            json!({"request_headers": "s3cret"}),
            "in routes[0].middlewares.request_headers",
        ),
        (
            "upstreams",
            "targets",
            json!([{"address": "http://me:s3cret@10.0.0.5:80"}]),
            "in upstreams[0].targets[0]",
        ),
        (
            "upstreams",
            "targets",
            json!([{"address": "me:s3cret@10.0.0.5:80"}]),
            "in upstreams[0].targets[0]",
        ),
    ] {
        let file = with(list, key, wrong);
        for args in [
            &["config", "validate", &file][..],
            &["config", "validate", &file, "--json"],
            &["config", "diff", &file],
            &["config", "diff", &file, "--json"],
            &["config", "apply", &file, "--dry-run"],
        ] {
            let (code, out) = cli(&env, &read, args).await;
            assert_eq!(code, Some(3), "{args:?}: {out}");
            assert!(out.contains(place), "{args:?}: {out}");
            assert!(!out.contains("s3cret"), "{args:?}: {out}");
        }
    }
    // A file that breaks a rule only is compared.
    let to = json!({"redirect": {"to": "https://me:s3cret@new.test"}});
    let file = with("routes", "middlewares", to);
    for json in [&[][..], &["--json"]] {
        let args = [&["config", "diff", &file][..], json].concat();
        let (code, out) = cli(&env, &read, &args).await;
        assert_eq!(code, Some(5), "{args:?}: {out}");
        assert!(out.contains("https://***@new.test"), "{args:?}: {out}");
        assert!(!out.contains("s3cret"), "{args:?}: {out}");
    }
}

/// The commands of a page's code blocks, as words; a variable is `1`. (None
/// of them needs more of a shell than this.)
fn commands_of(page: &str) -> Vec<Vec<String>> {
    let blocks = page.split("```").skip(1).step_by(2);
    let lines = blocks.flat_map(|b| {
        let b = b.replace("\\\n", " ");
        b.lines().map(str::to_owned).collect::<Vec<_>>()
    });
    let words = |line: String| {
        let line = line.trim_start().trim_start_matches("sudo ");
        let rest = line.strip_prefix("ployrix-gateway")?;
        let rest = rest.strip_prefix("-admin").unwrap_or(rest);
        let rest = rest.strip_prefix(' ')?;
        let mut words = vec![String::new()];
        let (mut quoted, mut variable) = (false, false);
        for c in rest.chars() {
            variable &= c.is_ascii_alphanumeric() || c == '_';
            let word = words.last_mut()?;
            match c {
                _ if variable => {}
                '"' | '\'' => quoted = !quoted,
                '$' => {
                    word.push('1');
                    variable = true;
                }
                ';' if !quoted => break,
                '#' | '|' | '>' | '&' if !quoted && word.is_empty() => break,
                ' ' if !quoted => words.push(String::new()),
                _ => word.push(c),
            }
        }
        words.retain(|w| !w.is_empty());
        Some(words)
    };
    lines.filter_map(words).collect()
}

/// What a page shows can be copied: the command is one, and nothing it needs
/// is left out.
#[actix_web::test]
async fn the_commands_of_the_pages_are_complete() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut folders = vec![root.join("docs"), root.join("website/src/content/docs")];
    let mut commands = std::collections::BTreeMap::new();
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).expect("a folder of pages") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                folders.push(path);
            } else if path.extension().is_some_and(|e| e == "md" || e == "mdx") {
                let text = std::fs::read_to_string(&path).expect("page");
                for words in commands_of(&text) {
                    commands.entry(words).or_insert_with(|| path.clone());
                }
            }
        }
    }
    let management = ployrix_gateway_admin::cli::COMMANDS;
    // (These of `node` work on the panel's own files.)
    let on_the_host = ["add", "remove", "invite", "enroll", "renew"];
    commands.retain(|words, _| {
        let word = |n: usize| words.get(n).map_or("", String::as_str);
        management.contains(&word(0)) && !(word(0) == "node" && on_the_host.contains(&word(1)))
    });
    assert!(commands.len() > 30, "{commands:?}");
    let nowhere = SocketAddr::from(([127, 0, 0, 1], 9));
    for (words, page) in commands {
        let args: Vec<&str> = words.iter().map(String::as_str).collect();
        let (code, out) = typed(nowhere, None, &args).await;
        assert_ne!(
            code,
            Some(2),
            "{}: {}\n{out}",
            page.display(),
            words.join(" ")
        );
    }
}

/// Who is no owner gets a word for the path of a secret file. Beside a file
/// that names the path this is no drift, and applied back it keeps the path.
#[cfg(feature = "ai-gateway")]
#[actix_web::test]
async fn a_path_that_is_not_shown_is_no_drift() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    b.me().await;
    let dir = tmpdir("cli-hidden-path");
    let key = dir.join("provider.key");
    std::fs::write(&key, "sk-test-key\n").expect("key");
    let provider = json!({"id": "local", "kind": "openai_compatible",
                          "base_url": "http://127.0.0.1:9/account-7/v1",
                          "api_key_file": key.to_string_lossy(),
                          "allow_private_addresses": true});
    let (s, v) = b.put("/api/v1/ai-gateway/providers/local", provider).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let all = ["read", "config_write", "settings"];
    let all = token(&mut b, &dir, "all", &all).await;
    let read = token(&mut b, &dir, "reader", &["read"]).await;
    let [whole, seen] = ["whole.json", "seen.json"].map(|f| dir.join(f));
    let [whole, seen] = [&whole, &seen].map(|f| f.to_str().expect("path"));
    for (token, file) in [(&all, whole), (&read, seen)] {
        let (code, out) = cli(&env, token, &["config", "export", "--output", file]).await;
        assert_eq!(code, Some(0), "{out}");
    }
    let text = |file| std::fs::read_to_string(file).expect("export");
    assert!(text(whole).contains("provider.key") && !text(seen).contains("provider.key"));
    for (token, file) in [(&read, whole), (&all, seen), (&read, seen)] {
        let (code, out) = cli(&env, token, &["config", "diff", file]).await;
        assert_eq!(code, Some(0), "{file}: {out}");
        // A word in the file stands for the path in use.
        assert_eq!(out.contains("no differences"), file == seen, "{out}");
        for at in ["api_key_file", "base_url"] {
            let open = out.contains(&format!("{at}: not compared"));
            assert_eq!(open, file == whole, "{file}: {out}");
        }
        assert!(!out.contains("provider.key"), "{file}: {out}");
    }
    let (code, out) = cli(&env, &all, &["config", "apply", seen]).await;
    assert_eq!(code, Some(0), "{out}");
    let (_, now) = running(&mut b).await;
    let provider = &now["ai_gateway"]["providers"][0];
    assert_eq!(provider["api_key_file"], key.to_str().expect("path"));
    assert_eq!(provider["base_url"], "http://127.0.0.1:9/account-7/v1");
}

/// Who is no owner does not see that a version has another path for a secret
/// file, and the panel cannot be asked with a word for it: the dry run says
/// that this is open.
#[cfg(feature = "ai-gateway")]
#[actix_web::test]
async fn a_rollback_dry_run_says_that_a_path_may_be_another() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    b.me().await;
    let dir = tmpdir("cli-rollback-path");
    let mut versions = Vec::new();
    for file in ["a.key", "b.key"] {
        let key = dir.join(file);
        std::fs::write(&key, "sk-test-key\n").expect("key");
        let provider = json!({"id": "local", "kind": "openai_compatible",
                              "base_url": "http://127.0.0.1:9/v1",
                              "api_key_file": key.to_string_lossy(),
                              "allow_private_addresses": true});
        let (s, v) = b.put("/api/v1/ai-gateway/providers/local", provider).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        versions.push(running(&mut b).await.0);
    }
    let plain = token(&mut b, &dir, "plain", &["read", "config_write"]).await;
    let all = ["read", "config_write", "settings"];
    let full = token(&mut b, &dir, "full", &all).await;
    let first = versions[0].to_string();
    let back = ["config", "rollback", &first];
    let (code, out) = cli(&env, &plain, &[&back[..], &["--yes"]].concat()).await;
    assert_eq!(code, Some(6), "{out}");
    let dry = [&back[..], &["--dry-run"]].concat();
    let (code, out) = cli(&env, &plain, &dry).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("only an owner may put that back"), "{out}");
    for (token, checked) in [(&plain, false), (&full, true)] {
        let (code, out) = cli(&env, token, &[&dry[..], &["--json"]].concat()).await;
        assert_eq!(code, Some(0), "{out}");
        let v: Value = serde_json::from_str(&out).expect("JSON");
        assert_eq!(v["permissions_checked"], checked, "{out}");
    }
}

/// What the panel warns about is printed beside a document that is valid, and
/// a plan that the token may not apply is shown and not sent.
#[actix_web::test]
async fn warnings_and_refused_plans_are_shown() {
    let env = start().await;
    let (mut b, _, _) = owner(&env).await;
    let dir = tmpdir("cli-warned");
    let ops = token(&mut b, &dir, "ops", &["read", "config_write"]).await;
    let (version, doc) = running(&mut b).await;

    let mut next = doc.clone();
    next["routes"][0]["middlewares"] = json!({"forward_auth": {"upstream": next["routes"][0]["action"]["upstream"], "path": "/check"}});
    let file = write(&dir, "gateway.json", &next);
    let (code, out) = cli(&env, &ops, &["config", "validate", &file]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("the service that guards it"), "{out}");
    let (code, out) = cli(&env, &ops, &["config", "validate", &file, "--json"]).await;
    assert_eq!(code, Some(0), "{out}");
    let v: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
    assert_eq!(v["valid"], true, "{v}");
    let warned = v["warnings"][0].as_str().unwrap_or_default();
    assert!(
        warned.starts_with("routes[0].middlewares.forward_auth: "),
        "{v}"
    );

    // PHP-FPM on this machine is an owner's to name.
    let id = doc["routes"][0]["id"].as_str().expect("id");
    let setup = [
        "app",
        "setup",
        id,
        "wordpress",
        "--root",
        "/srv/shop",
        "--fpm",
        "127.0.0.1:9000",
    ];
    let (code, out) = cli(&env, &ops, &setup).await;
    assert_eq!(code, Some(6), "{out}");
    assert!(
        out.contains("serves a WordPress") && out.contains("this token may not apply it: "),
        "{out}"
    );
    assert_eq!(running(&mut b).await.0, version);

    // The apply of the file says it too, whether or not the token could
    // apply it, and once.
    let reads = token(&mut b, &dir, "reads", &["read"]).await;
    for who in [&reads, &ops] {
        let (code, out) = cli(&env, who, &["config", "apply", &file, "--dry-run"]).await;
        assert_eq!(code, Some(0), "{out}");
        assert_eq!(
            out.matches("the service that guards it").count(),
            1,
            "{out}"
        );
    }
    let route = write(&dir, "route.json", &next["routes"][0]);
    let (code, out) = cli(&env, &ops, &["route", "put", id, &route, "--dry-run"]).await;
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(
        out.matches("the service that guards it").count(),
        1,
        "{out}"
    );
    let (code, out) = cli(&env, &ops, &["config", "apply", &file]).await;
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("the service that guards it"), "{out}");
}
