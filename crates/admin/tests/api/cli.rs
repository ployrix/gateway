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
    let usage = &usage[..usage.find("Options:").expect("options")];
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
