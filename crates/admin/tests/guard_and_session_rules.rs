//! Rules of the configuration guard, of backups and of sessions, tokens
//! and the sign-in throttle, tried the way someone with a lower role, a
//! token or many addresses would try them.
//!
//! Everything runs in-process on loopback with throwaway accounts and
//! folders; names are resolved by stand-in resolvers only.

use bytes::Bytes;
use http::{Method, StatusCode};
use http_body_util::{BodyExt, Full};
use ployrix_gateway::Gateway;
use ployrix_gateway::admin::{self, AdminToken};
use ployrix_gateway_admin::gateway::GatewayApi;
use ployrix_gateway_admin::guard::{self, Protected, Resolver, Who};
use ployrix_gateway_admin::rbac::Role;
use ployrix_gateway_admin::store::Store;
use ployrix_gateway_admin::web::{self, Panel, State};
use serde_json::{Value, json};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const GW_TOKEN: &str = "gateway-admin-token-for-tests-0123456789";
const PW: &str = "correct horse battery staple";

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "pgw-fixval-{tag}-{}-{}",
        std::process::id(),
        ployrix_security::random_token().expect("rng")[..8].to_owned()
    ));
    std::fs::create_dir_all(&d).expect("tmp");
    d
}

// --------------------------------------------------------------- guard

/// An Operator: may write configuration and certificates, nothing else.
const OP: Who = Who {
    owner: false,
    certificates: true,
    settings: false,
};

fn prot() -> Protected {
    Protected::new(
        Path::new("/var/lib/ployrix-gateway-admin"),
        Path::new("/var/lib/ployrix-gateway/admin-token"),
    )
}

fn base() -> Value {
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [
            {"id": "u", "tenant": "t", "targets": [{"address": "10.0.0.6:80"}]},
            // What an owner set up: a service of this machine.
            {"id": "local-tool", "tenant": "ops", "targets": [{"address": "127.0.0.1:9901"}]}
        ],
        "routes": [
            {"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
             "action": {"type": "forward", "upstream": "u"}},
            {"id": "tool", "tenant": "ops", "listeners": ["web"], "hosts": ["tool.internal.test"],
             "action": {"type": "forward", "upstream": "local-tool"}}
        ]
    })
}

fn push(doc: &mut Value, section: &str, item: Value) {
    doc[section].as_array_mut().expect(section).push(item);
}

/// A resolver that knows no name at all (as one that cannot be reached).
fn knows_nothing() -> Resolver {
    Resolver::custom(|_, _| async { Err(std::io::Error::other("no such name")) })
}

async fn op_change(old: &Value, new: &Value, r: &Resolver) -> Result<(), String> {
    guard::check(Some(old), new, OP, &prot()).map_err(|e| e.0)?;
    r.check_added(Some(old), new).await.map_err(|e| e.0)
}

/// Written forms of local addresses. None of these reaches the resolver:
/// they are refused as written.
#[tokio::test]
async fn written_forms_of_local_addresses_are_refused_for_an_operator() {
    let old = base();
    for bad in [
        "0X7F.0.0.1:80",
        "0x7F000001:80",
        "00000177.0.0.1:80",
        "127.0.0.1.:80",
        "localhost.:80",
        "LocalHost:80",
        "a.b.LOCALHOST:80",
        "[::ffff:7f00:1]:80",
        "[::ffff:127.0.0.1]:80",
        "[0:0:0:0:0:ffff:a9fe:a9fe]:80",
        "[::1]:80",
        "[0::0]:80",
        "[fe80::1]:80",
        "[febf::1]:80",
        "[fd00:ec2::254]:80",
        "169.254.169.254:80",
        "0.0.0.0:80",
        "user@127.0.0.1:80",
        "127.0.0.1",
        "2130706433",
        "0x7f.1",
    ] {
        let mut new = base();
        push(
            &mut new,
            "upstreams",
            json!({"id": "x", "tenant": "t", "targets": [{"address": bad}]}),
        );
        let r = op_change(&old, &new, &knows_nothing()).await;
        assert!(r.is_err(), "{bad} was accepted for an Operator");
    }
    // Changing an existing target in place, renaming its upstream or moving
    // it to another tenant never hides a new address: addresses are
    // compared as a set over the whole document.
    let mut new = base();
    new["upstreams"][0]["targets"][0]["address"] = json!("127.0.0.1:22");
    assert!(op_change(&old, &new, &knows_nothing()).await.is_err());
    let mut new = base();
    new["upstreams"][0]["id"] = json!("renamed");
    new["routes"][0]["action"]["upstream"] = json!("renamed");
    new["upstreams"][0]["targets"]
        .as_array_mut()
        .expect("targets")
        .push(json!({"address": "169.254.169.254:80"}));
    assert!(op_change(&old, &new, &knows_nothing()).await.is_err());
}

/// A metadata address outside the link-local range, and IPv6 literals
/// that carry a local IPv4 address (NAT64, 6to4, IPv4-compatible), are
/// refused as written: a literal never reaches the gateway's resolver, so
/// the panel is the only judge of it. The same forms around an ordinary
/// address stay usable.
#[tokio::test]
async fn literals_that_carry_a_local_address_are_refused_for_an_operator() {
    let old = base();
    let with = |address: &str| {
        let mut new = base();
        push(
            &mut new,
            "upstreams",
            json!({"id": "x", "tenant": "t", "targets": [{"address": address}]}),
        );
        new
    };
    for bad in [
        "100.100.100.200:80",
        "[64:ff9b::a9fe:a9fe]:80",
        "[2002:7f00:1::]:80",
        "[::127.0.0.1]:80",
        "[::ffff:100.100.100.200]:80",
        "[64:ff9b::100.100.100.200]:80",
    ] {
        let r = op_change(&old, &with(bad), &knows_nothing()).await;
        assert!(r.is_err(), "{bad} was accepted for an Operator");
        // A name that resolves to it is refused too.
        let ip: std::net::IpAddr = bad
            .trim_end_matches(":80")
            .trim_matches(['[', ']'])
            .parse()
            .expect("address");
        let r = Resolver::custom(move |_, _| async move { Ok(vec![ip]) });
        let named = op_change(&old, &with("app.attacker.test:80"), &r).await;
        assert!(named.is_err(), "a name for {bad} was accepted");
    }
    for fine in [
        "100.100.100.201:80",
        "[64:ff9b::c000:201]:80",
        "[2002:c000:201::1]:80",
        "[::192.0.2.1]:80",
    ] {
        op_change(&old, &with(fine), &knows_nothing())
            .await
            .unwrap_or_else(|e| panic!("{fine}: {e}"));
    }
}

/// A name that resolves to this machine is
/// refused whatever else resolves, in any letter case; a name that does
/// not resolve passes, as the author says.
#[tokio::test]
async fn resolved_names_are_judged_by_every_address() {
    let r = Resolver::custom(|host, _| async move {
        Ok(match host.as_str() {
            "rebind.test" => vec![
                IpAddr::from([203, 0, 113, 9]),
                "::ffff:127.0.0.1".parse().expect("ip"),
            ],
            "ok.test" => vec![IpAddr::from([203, 0, 113, 9])],
            _ => return Err(std::io::Error::other("no such name")),
        })
    });
    let old = base();
    for (name, refused) in [
        ("rebind.test:80", true),
        ("REBIND.Test.:80", true),
        ("ok.test:80", false),
        ("nowhere.test:80", false),
    ] {
        let mut new = base();
        push(
            &mut new,
            "upstreams",
            json!({"id": "x", "tenant": "t", "targets": [{"address": name}]}),
        );
        assert_eq!(op_change(&old, &new, &r).await.is_err(), refused, "{name}");
    }
}

/// A target counts as kept only in the upstream that had it. An Operator
/// who gives a new upstream of their own the loopback address some other
/// upstream already has (one an owner set up for another tenant, or the
/// panel's own `system` upstream) is adding it, and is refused.
#[tokio::test]
async fn an_operator_cannot_reuse_a_local_target_of_another_upstream() {
    let old = base();
    let mut new = base();
    push(
        &mut new,
        "upstreams",
        json!({"id": "mine", "tenant": "t", "targets": [{"address": "127.0.0.1:9901"}]}),
    );
    push(
        &mut new,
        "routes",
        json!({"id": "mine", "tenant": "t", "listeners": ["web"], "hosts": ["public.test"],
               "action": {"type": "forward", "upstream": "mine"}}),
    );
    let r = op_change(&old, &new, &knows_nothing()).await;
    assert!(
        r.is_err(),
        "an Operator added upstream 'mine' -> 127.0.0.1:9901 (this machine) because upstream \
         'local-tool' of tenant 'ops' already had that address"
    );
}

/// A PHP action's `fpm` is `host:port` (or `unix:`): a FastCGI connection
/// the gateway opens. It is judged like an upstream target, as written
/// and by what a name resolves to.
#[tokio::test]
async fn an_operator_cannot_aim_fastcgi_at_this_machine() {
    let old = base();
    for fpm in ["127.0.0.1:9000", "169.254.169.254:80", "localhost:9000"] {
        let mut new = base();
        push(
            &mut new,
            "routes",
            json!({"id": "php", "tenant": "t", "listeners": ["web"], "hosts": ["php.test"],
                   "action": {"type": "php", "root": "/var/www/site", "fpm": fpm}}),
        );
        // The document itself is one the gateway accepts.
        ployrix_gateway_config::GatewayConfig::from_json(new.to_string().as_bytes())
            .expect("a valid document");
        let r = op_change(&old, &new, &knows_nothing()).await;
        assert!(r.is_err(), "an Operator set fpm to {fpm}");
    }
}

/// A listener's `trusted_proxies` decides whose `X-Forwarded-For` the
/// gateway believes, and so which client address it hands to the panel in
/// `X-Real-IP` on the panel's socket (what the sign-in throttle and the
/// `--allow` list judge). Changing it is the owner's.
#[tokio::test]
async fn an_operator_cannot_widen_trusted_proxies() {
    let old = base();
    let mut new = base();
    new["listeners"][0]["trusted_proxies"] = json!(["0.0.0.0/0", "::/0"]);
    new["listeners"][0]["trust_all_peers"] = json!(true);
    ployrix_gateway_config::GatewayConfig::from_json(new.to_string().as_bytes())
        .expect("a valid document");
    let r = op_change(&old, &new, &knows_nothing()).await;
    assert!(
        r.is_err(),
        "an Operator made every peer a trusted proxy of the listener"
    );
    // A narrow range is the owner's to set as well, and so is the switch
    // that says a wide one is meant.
    let mut narrow = base();
    narrow["listeners"][0]["trusted_proxies"] = json!(["10.0.0.1/32"]);
    assert!(op_change(&old, &narrow, &knows_nothing()).await.is_err());
    let mut said = new.clone();
    said["listeners"][0]["trust_all_peers"] = json!(false);
    assert!(op_change(&new, &said, &knows_nothing()).await.is_err());
}

/// `[::1%1]:80` is a socket address to the gateway and connects to this
/// machine. The guard reads it as the literal it is (the zone left out),
/// whatever the resolver would say.
#[tokio::test]
async fn a_scoped_loopback_literal_is_refused_as_written() {
    let old = base();
    let mut new = base();
    push(
        &mut new,
        "upstreams",
        json!({"id": "x", "tenant": "t", "targets": [{"address": "[::1%1]:80"}]}),
    );
    ployrix_gateway_config::GatewayConfig::from_json(new.to_string().as_bytes())
        .expect("the gateway takes it as a socket address");
    assert!(
        "[::1%1]:80".parse::<SocketAddr>().is_ok(),
        "a socket address to the standard library"
    );
    let r = op_change(&old, &new, &knows_nothing()).await;
    assert!(
        r.is_err(),
        "[::1%1]:80 passed the written check and a resolver that does not know it"
    );
}

/// The same with the system resolver (a numeric lookup, nothing leaves
/// this machine).
#[tokio::test]
async fn a_scoped_loopback_literal_is_refused_with_the_system_resolver() {
    let old = base();
    let mut new = base();
    push(
        &mut new,
        "upstreams",
        json!({"id": "x", "tenant": "t", "targets": [{"address": "[::1%1]:80"}]}),
    );
    let r = op_change(&old, &new, &Resolver::default()).await;
    eprintln!("system resolver on [::1%1]:80 -> {r:?}");
    assert!(r.is_err(), "the system resolver did not read ::1%1: {r:?}");
}

/// The panel's check of names is bounded in time, and what it could not
/// finish in that time is not passed: names that never answer do not get
/// a name that resolves to this machine through behind them. An owner is
/// not held to the check.
#[tokio::test]
async fn names_that_never_answer_do_not_carry_a_local_one_past_the_check() {
    let r = Resolver::custom(|host, _| async move {
        if host == "zz.loop.test" {
            return Ok(vec![IpAddr::from([127, 0, 0, 1])]);
        }
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        Ok(Vec::new())
    });
    let old = base();
    let mut new = base();
    // Names are looked up in sorted order, sixteen at a time, three
    // seconds each, ten seconds in all: 64 slow ones come first.
    let mut targets: Vec<Value> = (0..64)
        .map(|i| json!({"address": format!("a{i:02}.slow.test:80")}))
        .collect();
    targets.push(json!({"address": "zz.loop.test:80"}));
    push(
        &mut new,
        "upstreams",
        json!({"id": "x", "tenant": "t", "targets": targets}),
    );
    let started = std::time::Instant::now();
    let refused = op_change(&old, &new, &r).await.expect_err(
        "a name that resolves to this machine passed the check behind names that never answer",
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(15),
        "the check is still bounded: {:?}",
        started.elapsed()
    );
    assert!(refused.contains("only an owner"), "{refused}");
}

/// One name that gives no answer in time is refused for a non-owner; a
/// name the resolver answers for with "no such name" still passes (there
/// is no address to judge yet), and so does a change that adds no name.
#[tokio::test]
async fn a_name_that_cannot_be_checked_in_time_is_refused_for_an_operator() {
    let r = Resolver::custom(|host, _| async move {
        match host.as_str() {
            "slow.test" => {
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                Ok(Vec::new())
            }
            "far.test" => Ok(vec![IpAddr::from([203, 0, 113, 7])]),
            _ => Err(std::io::Error::other("no such name")),
        }
    });
    let old = base();
    let with = |addr: &str| {
        let mut new = base();
        push(
            &mut new,
            "upstreams",
            json!({"id": "x", "tenant": "t", "targets": [{"address": addr}]}),
        );
        new
    };
    let refused = op_change(&old, &with("slow.test:80"), &r)
        .await
        .expect_err("a name that never answered was passed");
    assert!(refused.contains("could not be checked"), "{refused}");
    op_change(&old, &with("far.test:80"), &r)
        .await
        .expect("a name that resolves elsewhere");
    op_change(&old, &with("later.test:80"), &r)
        .await
        .expect("a name that does not exist now");
    // Kept as it was, the slow name is not looked up again.
    let kept = with("slow.test:80");
    let mut edited = kept.clone();
    edited["routes"][0]["hosts"] = json!(["b.test"]);
    op_change(&kept, &edited, &r)
        .await
        .expect("a change that adds no name");
}

// ------------------------------------------- ports probed on a target

/// The port a health check probes is a place the gateway connects to: on
/// a target of this machine (one an owner added) an Operator may not set
/// or change it, on a target elsewhere they may. The owner may do both.
#[tokio::test]
async fn an_operator_cannot_aim_a_health_check_at_another_local_port() {
    let r = knows_nothing();
    // An owner's upstream on this machine, with and without a check.
    let mut old = base();
    push(
        &mut old,
        "upstreams",
        json!({"id": "local", "tenant": "t", "targets": [{"address": "127.0.0.1:3000"}],
               "health_check": {"path": "/health"}}),
    );
    push(
        &mut old,
        "upstreams",
        json!({"id": "far", "tenant": "t", "targets": [{"address": "203.0.113.7:3000"}],
               "health_check": {"path": "/health"}}),
    );
    let at = |doc: &Value, id: &str| {
        doc["upstreams"]
            .as_array()
            .expect("upstreams")
            .iter()
            .position(|u| u["id"] == id)
            .expect("upstream")
    };
    let mut probe = old.clone();
    let i = at(&probe, "local");
    probe["upstreams"][i]["health_check"]["port"] = json!(9901);
    let refused = op_change(&old, &probe, &r)
        .await
        .expect_err("an Operator aimed a health check at another port of this machine");
    assert!(refused.contains("only an owner"), "{refused}");
    // Changing an owner's probe port to another one is the same.
    let mut moved = probe.clone();
    moved["upstreams"][i]["health_check"]["port"] = json!(22);
    assert!(op_change(&probe, &moved, &r).await.is_err());
    // Other fields of the check, and the port on a target elsewhere.
    let mut slower = probe.clone();
    slower["upstreams"][i]["health_check"]["interval_ms"] = json!(10_000);
    op_change(&probe, &slower, &r)
        .await
        .expect("other fields of the check");
    let mut elsewhere = old.clone();
    let j = at(&elsewhere, "far");
    elsewhere["upstreams"][j]["health_check"]["port"] = json!(9901);
    op_change(&old, &elsewhere, &r)
        .await
        .expect("a probe port on a target elsewhere");
    // The owner.
    let owner = Who { owner: true, ..OP };
    guard::check(Some(&old), &probe, owner, &prot()).expect("the owner");
}

/// The address of the web application firewall (and its health port) is a
/// place requests are sent to: on this machine only an owner sets it,
/// also for an account that holds Settings.
#[tokio::test]
async fn a_non_owner_cannot_aim_the_firewall_hop_at_this_machine() {
    let r = knows_nothing();
    let admin = Who {
        settings: true,
        ..OP
    };
    let change = |old: &Value, new: &Value| {
        guard::check(Some(old), new, admin, &prot()).map_err(|guard::Refused(m)| m)
    };
    let old = base();
    let mut local = base();
    local["waf"] = json!({"address": "127.0.0.1:9901"});
    let refused = change(&old, &local).expect_err("a local firewall address by a non-owner");
    assert!(refused.contains("only an owner"), "{refused}");
    let mut far = base();
    far["waf"] = json!({"address": "203.0.113.9:8080"});
    change(&old, &far).expect("a firewall elsewhere");
    r.check_added(Some(&old), &far).await.expect("no name");
    // An owner's local firewall stays as it is while a non-owner changes
    // how it fails; its health port does not move.
    let mut tuned = local.clone();
    tuned["waf"]["fail_mode"] = json!("open");
    change(&local, &tuned).expect("another setting of a kept address");
    let mut probed = local.clone();
    probed["waf"]["health_port"] = json!(22);
    assert!(change(&local, &probed).is_err());
}

// ------------------------------------------------------- cluster peers

/// The peers a gateway asks for an ACME challenge it does not know are
/// believed for every host: only an owner names them.
#[tokio::test]
async fn only_an_owner_changes_the_cluster_peers() {
    let r = knows_nothing();
    let old = base();
    let mut new = base();
    new["cluster"] = json!({"challenge_peers": ["203.0.113.50:80"]});
    for who in [
        OP,
        Who {
            settings: true,
            certificates: true,
            ..OP
        },
    ] {
        let refused = guard::check(Some(&old), &new, who, &prot())
            .map_err(|guard::Refused(m)| m)
            .expect_err("a non-owner named a challenge peer");
        assert!(refused.contains("cluster"), "{refused}");
        // Removing or changing an owner's peers is the same.
        assert!(guard::check(Some(&new), &old, who, &prot()).is_err());
    }
    let owner = Who { owner: true, ..OP };
    guard::check(Some(&old), &new, owner, &prot()).expect("the owner");
    // A non-owner's other changes leave an owner's peers alone.
    let mut edited = new.clone();
    edited["routes"][0]["hosts"] = json!(["b.test"]);
    op_change(&new, &edited, &r)
        .await
        .expect("a change beside the peers");
}

// ------------------------------------------------- secret file paths

/// Paths of secret files are replaced for readers who are not owners, in
/// every section; written back unchanged, the marker stands for the
/// stored path of the same item. It cannot be moved to another item, used
/// where nothing is stored, or kept after the item changed its name.
#[test]
fn hidden_secret_paths_are_kept_only_where_they_were() {
    let stored = json!({
        "ai_gateway": {"providers": [
            {"id": "one", "api_key_file": "/etc/keys/one.key"},
            {"id": "two", "api_key_file": "/etc/keys/two.key"},
            {"id": "open"}
        ]},
        "api_gateway": {
            "oidc_clients": [{"id": "web", "client_secret_file": "/etc/keys/web.secret",
                              "cookie_key_file": "/etc/keys/web.cookie"}],
            "introspection_providers": [{"id": "idp", "client_secret_file": "/etc/keys/idp"}]
        },
        "sources": {"consul": {"api_token_file": "/etc/keys/consul"}}
    });
    let mut shown = stored.clone();
    guard::hide_secret_paths(&mut shown);
    let text = shown.to_string();
    assert!(!text.contains("/etc/keys"), "{text}");
    assert_eq!(
        shown["ai_gateway"]["providers"][0]["api_key_file"],
        guard::HIDDEN
    );
    assert!(
        shown["ai_gateway"]["providers"][2]
            .get("api_key_file")
            .is_none()
    );
    assert!(guard::may_hold_hidden(text.as_bytes()));
    assert!(!guard::may_hold_hidden(stored.to_string().as_bytes()));

    // Sent back as read, in another order: every path is the stored one.
    let mut back = shown.clone();
    back["ai_gateway"]["providers"]
        .as_array_mut()
        .expect("providers")
        .reverse();
    guard::restore_secret_paths(Some(&stored), &mut back).expect("restore");
    let by_id = |doc: &Value, id: &str| {
        doc["ai_gateway"]["providers"]
            .as_array()
            .expect("providers")
            .iter()
            .find(|p| p["id"] == id)
            .cloned()
            .expect("provider")
    };
    assert_eq!(by_id(&back, "one")["api_key_file"], "/etc/keys/one.key");
    assert_eq!(by_id(&back, "two")["api_key_file"], "/etc/keys/two.key");
    assert_eq!(
        back["api_gateway"]["oidc_clients"][0]["cookie_key_file"],
        "/etc/keys/web.cookie"
    );
    assert_eq!(
        back["sources"]["consul"]["api_token_file"],
        "/etc/keys/consul"
    );

    let refused = |mut doc: Value| {
        guard::restore_secret_paths(Some(&stored), &mut doc)
            .map_err(|guard::Refused(m)| m)
            .expect_err("a marker that stands for nothing was accepted")
    };
    // On an item that has no stored path.
    let mut d = shown.clone();
    d["ai_gateway"]["providers"][2]["api_key_file"] = json!(guard::HIDDEN);
    assert!(refused(d).contains("none is stored"));
    // On a new item, and on an item renamed (its path is another item's).
    let mut d = shown.clone();
    d["ai_gateway"]["providers"]
        .as_array_mut()
        .expect("providers")
        .push(json!({"id": "new", "api_key_file": guard::HIDDEN}));
    refused(d);
    let mut d = shown.clone();
    d["ai_gateway"]["providers"][0]["id"] = json!("renamed");
    refused(d);
    // Two items of one id: neither stands for the stored one.
    let mut d = shown.clone();
    d["ai_gateway"]["providers"]
        .as_array_mut()
        .expect("providers")
        .push(json!({"id": "one", "api_key_file": guard::HIDDEN}));
    refused(d);
    // Under another key of the same item.
    let mut d = shown.clone();
    d["api_gateway"]["introspection_providers"][0]["cookie_key_file"] = json!(guard::HIDDEN);
    refused(d);
    // With nothing stored at all.
    let mut d = shown.clone();
    assert!(guard::restore_secret_paths(None, &mut d).is_err());
}

// ------------------------------------------------------------ backups

/// The panel's account owns the data directory, and `ployrix-gateway-admin
/// backup create` may be run as root. A link planted as `<data>/backups`
/// is not followed: nothing outside changes mode and no file lands there.
#[cfg(unix)]
#[tokio::test]
async fn a_backup_never_goes_through_a_planted_link() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tmpdir("backup");
    let data = dir.join("admin");
    let outside = dir.join("outside");
    std::fs::create_dir_all(&outside).expect("outside");
    std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o755)).expect("mode");
    let store = Store::open(&data).await.expect("store");
    // What the panel's account can do in its own data directory.
    let _ = std::fs::remove_dir_all(data.join("backups"));
    std::os::unix::fs::symlink(&outside, data.join("backups")).expect("link");

    let made = store.backup_create(3).await;
    let mode = std::fs::metadata(&outside)
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    let written: Vec<_> = std::fs::read_dir(&outside)
        .expect("list")
        .flatten()
        .map(|e| e.file_name())
        .collect();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        mode == 0o755 && written.is_empty(),
        "backup through a link: result {:?}; the folder outside the data directory is now mode \
         {mode:o} (was 755) and holds {written:?}",
        made.map(|b| b.name)
    );
}

// ------------------------------------------------------- HTTP harness

fn doc(host: &str) -> Value {
    json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": "127.0.0.1:9"}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": [host],
                    "action": {"type": "forward", "upstream": "u"}}]
    })
}

struct Env {
    addr: SocketAddr,
    store_dir: PathBuf,
    gw: Arc<Gateway>,
    _srv: actix_web::dev::ServerHandle,
}

/// The panel and a real gateway behind its real admin API.
/// `trusted_proxies`: peers whose `X-Forwarded-For` the panel believes.
async fn start(trusted_proxies: Vec<IpAddr>) -> Env {
    let gw = Gateway::new(Some(tmpdir("gw-state")));
    gw.apply(
        ployrix_gateway_config::GatewayConfig::from_json(doc("a.test").to_string().as_bytes())
            .expect("doc"),
    )
    .await
    .expect("apply");
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let gw_addr = l.local_addr().expect("addr");
    tokio::spawn(admin::serve(
        l,
        gw.clone(),
        Some(AdminToken::new(GW_TOKEN).expect("token")),
    ));

    let dir = tmpdir("data");
    let token_file = dir.join("gw-token");
    std::fs::write(&token_file, GW_TOKEN).expect("token file");
    let store = Store::open(&dir.join("admin")).await.expect("store");
    let held = std::net::TcpListener::bind("127.0.0.1:0").expect("port");
    let port = held.local_addr().expect("addr").port();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let public_url = format!("http://127.0.0.1:{port}");
    let state = Arc::new(State {
        store,
        gateway: GatewayApi::new(gw_addr, token_file).expect("api"),
        panel: Panel {
            public_url: public_url.clone(),
            allow: vec![],
            trusted_proxies,
            proxy_socket: None,
            browse_roots: vec![],
            sites: None,
            root_socket: None,
            tcp: true,
            own_ports: vec![],
            web: true,
        },
        assets: None,
        passkeys: ployrix_gateway_admin::passkey::Passkeys::new(&public_url),
        breach: ployrix_gateway_admin::breached::Breach::off(),
        host: None,
        previews: Default::default(),
        geoip: ployrix_gateway_admin::geoip::Updater::off(),
        // No name is ever looked up outside this process.
        resolver: knows_nothing(),
        watching: Default::default(),
    });
    // The listener that chose the port is the one the server accepts on:
    // let go and bound again, another test's listener could be given it.
    let srv = web::server_listening(state.clone(), held, None).expect("server");
    let handle = srv.handle();
    actix_web::rt::spawn(srv);
    Env {
        addr,
        store_dir: dir.join("admin"),
        gw,
        _srv: handle,
    }
}

struct Browser {
    addr: SocketAddr,
    cookie: Option<String>,
    csrf: Option<String>,
    bearer: Option<String>,
    /// Sent as `X-Forwarded-For` (believed only from a trusted proxy).
    forwarded_for: Option<String>,
}

impl Browser {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            cookie: None,
            csrf: None,
            bearer: None,
            forwarded_for: None,
        }
    }

    async fn call(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let tcp = tokio::net::TcpStream::connect(self.addr)
            .await
            .expect("connect");
        let (mut send, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp))
                .await
                .expect("handshake");
        tokio::spawn(conn);
        let mut req = http::Request::builder()
            .method(method)
            .uri(path)
            .header("host", self.addr.to_string());
        if let Some(c) = &self.cookie {
            req = req.header("cookie", c);
        }
        if let Some(t) = &self.csrf {
            req = req.header("x-csrf-token", t);
        }
        if let Some(b) = &self.bearer {
            req = req.header("authorization", format!("Bearer {b}"));
        }
        if let Some(f) = &self.forwarded_for {
            req = req.header("x-forwarded-for", f);
        }
        let bytes = match body {
            Some(v) => {
                req = req.header("content-type", "application/json");
                Bytes::from(v.to_string())
            }
            None => Bytes::new(),
        };
        let resp = send
            .send_request(req.body(Full::new(bytes)).expect("req"))
            .await
            .expect("send");
        let status = resp.status();
        let headers = resp.headers().clone();
        for v in headers.get_all("set-cookie") {
            let v = v.to_str().expect("cookie");
            let pair = v.split(';').next().expect("pair");
            if pair.ends_with('=') {
                self.cookie = None;
            } else {
                self.cookie = Some(pair.to_owned());
            }
        }
        let body = resp.into_body().collect().await.expect("body").to_bytes();
        let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        if let Some(t) = v.get("csrf").and_then(Value::as_str) {
            self.csrf = Some(t.to_owned());
        }
        (status, v)
    }

    async fn get(&mut self, p: &str) -> (StatusCode, Value) {
        self.call(Method::GET, p, None).await
    }
    async fn post(&mut self, p: &str, b: Value) -> (StatusCode, Value) {
        self.call(Method::POST, p, Some(b)).await
    }
    async fn put(&mut self, p: &str, b: Value) -> (StatusCode, Value) {
        self.call(Method::PUT, p, Some(b)).await
    }
    async fn me(&mut self) -> Value {
        let (s, v) = self.get("/api/v1/auth/me").await;
        assert_eq!(s, StatusCode::OK, "{v}");
        self.csrf = v["csrf"].as_str().map(str::to_owned);
        v
    }
}

fn base32_decode(s: &str) -> Vec<u8> {
    let (mut bits, mut n, mut out) = (0u32, 0, Vec::new());
    for c in s.bytes().filter(|c| *c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => panic!("base32"),
        };
        bits = (bits << 5) | u32::from(v);
        n += 5;
        if n >= 8 {
            out.push((bits >> (n - 8)) as u8);
            n -= 8;
        }
    }
    out
}

fn totp(secret: &[u8], offset: i64) -> String {
    let step = ployrix_security::totp::step_at(ployrix_gateway_admin::store::now()) + offset;
    format!("{:06}", ployrix_security::totp::code_at(secret, step))
}

/// First owner through the setup token, with TOTP enrolled; signed in.
async fn owner(env: &Env) -> (Browser, Vec<u8>) {
    let store = Store::open(&env.store_dir).await.expect("store");
    let path = ployrix_gateway_admin::setup_token_issue(&store)
        .await
        .expect("issue")
        .expect("no users yet");
    let token = std::fs::read_to_string(&path)
        .expect("token")
        .trim()
        .to_owned();
    let mut b = Browser::new(env.addr);
    let (s, _) = b
        .post(
            "/api/v1/auth/setup",
            json!({"setup_token": token, "email": "o@example.com", "password": PW}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = b.post("/api/v1/auth/enroll/begin", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let secret = base32_decode(v["secret"].as_str().expect("secret"));
    let (s, _) = b
        .post(
            "/api/v1/auth/enroll/confirm",
            json!({"code": totp(&secret, 0)}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    b.me().await;
    (b, secret)
}

/// A signed-in member of `role` with an enrolled second factor.
async fn member(env: &Env, email: &str, role: Role) -> Browser {
    let store = Store::open(&env.store_dir).await.expect("store");
    let secret = b"member-totp-secret-0123456789".to_vec();
    store
        .create_enrolled_user(email, PW, role, &secret, &[])
        .await
        .expect("member");
    let mut b = Browser::new(env.addr);
    let (s, _) = b
        .post(
            "/api/v1/auth/login",
            json!({"email": email, "password": PW}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = b
        .post("/api/v1/auth/mfa", json!({"code": totp(&secret, 1)}))
        .await;
    assert_eq!(s, StatusCode::OK);
    b.me().await;
    b
}

async fn token(b: &mut Browser, name: &str, scopes: Value) -> Browser {
    let (s, v) = b
        .post(
            "/api/v1/tokens",
            json!({"name": name, "scopes": scopes, "days": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let mut t = Browser::new(b.addr);
    t.bearer = Some(v["token"].as_str().expect("token").to_owned());
    t
}

/// A loopback server that answers every request with a marker body.
async fn marker_upstream(marker: &'static str) -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{marker}",
                            marker.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    addr
}

async fn through_gateway(addr: SocketAddr, host: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    s.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .expect("write");
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    String::from_utf8_lossy(&out).into_owned()
}

// ------------------------------------- a kept target, end to end

/// Through the real API and a real gateway: the owner keeps a service of
/// this machine behind an upstream of the panel's own tenant (`system`,
/// which an Operator may not touch). The Operator's own upstream with the
/// same address is refused, and the service is not reachable on a route
/// of theirs.
#[actix_web::test]
async fn an_operator_cannot_publish_a_local_target_another_upstream_has() {
    let internal = marker_upstream("INTERNAL-REACHED").await;
    let env = start(vec![]).await;
    let (mut o, _) = owner(&env).await;
    let (_, v) = o.get("/api/v1/config").await;
    let mut d = doc("a.test");
    push(
        &mut d,
        "upstreams",
        json!({"id": "panel", "tenant": "system", "targets": [{"address": internal.to_string()}]}),
    );
    push(
        &mut d,
        "routes",
        json!({"id": "panel", "tenant": "system", "listeners": ["web"], "hosts": ["panel.test"],
               "middlewares": {"ip_allowlist": ["10.0.0.0/8"]},
               "action": {"type": "forward", "upstream": "panel"}}),
    );
    let (s, v) = o
        .put(
            "/api/v1/config",
            json!({"document": d, "base": v["version"], "note": "owner"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let web = env.gw.listener_addr("web").await.expect("listener");
    assert!(
        !through_gateway(web, "panel.test")
            .await
            .contains("INTERNAL-REACHED"),
        "the owner's route is closed to this client"
    );

    let mut op = member(&env, "op@example.com", Role::Operator).await;
    push(
        &mut d,
        "upstreams",
        json!({"id": "mine", "tenant": "t", "targets": [{"address": internal.to_string()}]}),
    );
    push(
        &mut d,
        "routes",
        json!({"id": "mine", "tenant": "t", "listeners": ["web"], "hosts": ["open.test"],
               "action": {"type": "forward", "upstream": "mine"}}),
    );
    let (s, v2) = op
        .put(
            "/api/v1/config",
            json!({"document": d, "base": v["version"], "note": "operator"}),
        )
        .await;
    let reached = if s == StatusCode::OK {
        through_gateway(web, "open.test").await
    } else {
        String::new()
    };
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "an Operator published {internal} (this machine) on a route of their own; answer through \
         it: {:?} :: {v2}",
        reached.lines().last()
    );
}

/// The panel behind the gateway, its listener on every address of this
/// machine: an Operator may not have the gateway answer its visitors with
/// an application of theirs, by a second listener on the same port or by
/// taking the place of the first.
#[actix_web::test]
async fn an_operator_cannot_answer_where_the_panels_visitors_arrive() {
    let panel = marker_upstream("THE-PANEL").await;
    let mine = marker_upstream("NOT-THE-PANEL").await;
    let env = start(vec![]).await;
    let (mut o, _) = owner(&env).await;
    let (_, v) = o.get("/api/v1/config").await;
    let free = || {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("port");
        l.local_addr().expect("address").port()
    };
    let (port, other) = (free(), free());
    let listener =
        |name: &str, at: String| json!({"name": name, "address": at, "protocol": "http"});
    let mut d = doc("a.test");
    d["listeners"] = json!([listener("web", format!("0.0.0.0:{port}"))]);
    push(
        &mut d,
        "upstreams",
        json!({"id": "panel", "tenant": "system", "targets": [{"address": panel.to_string()}]}),
    );
    push(
        &mut d,
        "upstreams",
        json!({"id": "mine", "tenant": "t", "targets": [{"address": mine.to_string()}]}),
    );
    push(
        &mut d,
        "routes",
        json!({"id": "panel", "tenant": "system", "listeners": ["web"], "hosts": ["panel.test"],
               "action": {"type": "forward", "upstream": "panel"}}),
    );
    let (s, v) = o
        .put(
            "/api/v1/config",
            json!({"document": d, "base": v["version"], "note": "owner"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let at = SocketAddr::from(([127, 0, 0, 1], port));
    assert!(
        through_gateway(at, "panel.test")
            .await
            .contains("THE-PANEL")
    );

    let mut op = member(&env, "op@example.com", Role::Operator).await;
    let everybody = json!({"id": "mine", "tenant": "t", "listeners": ["mine"], "hosts": ["*"],
                           "action": {"type": "forward", "upstream": "mine"}});
    let mut beside = d.clone();
    push(
        &mut beside,
        "listeners",
        listener("mine", format!("127.0.0.1:{port}")),
    );
    push(&mut beside, "routes", everybody.clone());
    let mut moved = d.clone();
    moved["listeners"][0]["address"] = json!(format!("127.0.0.1:{other}"));
    let mut instead = moved.clone();
    push(
        &mut instead,
        "listeners",
        listener("mine", format!("0.0.0.0:{port}")),
    );
    push(&mut instead, "routes", everybody.clone());
    for (what, steps) in [
        ("beside it", vec![&beside]),
        ("in its place", vec![&moved, &instead]),
    ] {
        for step in steps {
            let (_, v) = op.get("/api/v1/config").await;
            let sent = json!({"document": step, "base": v["version"], "note": what});
            let (s, v) = op.put("/api/v1/config", sent).await;
            let answer = through_gateway(at, "panel.test").await;
            let who = answer.lines().last().map(str::to_owned);
            assert_eq!(s, StatusCode::FORBIDDEN, "{what}: {who:?} answers: {v}");
            assert_eq!(who.as_deref(), Some("THE-PANEL"), "{what}");
        }
    }
    // Another port is theirs, but not the panel's name on it: a browser
    // sends the panel's cookie to every port of its host.
    let theirs = free();
    let mut elsewhere = d.clone();
    push(
        &mut elsewhere,
        "listeners",
        listener("mine", format!("127.0.0.1:{theirs}")),
    );
    push(&mut elsewhere, "routes", everybody);
    let (_, v) = op.get("/api/v1/config").await;
    let sent = json!({"document": elsewhere, "base": v["version"], "note": "elsewhere"});
    let (s, v) = op.put("/api/v1/config", sent).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let at = SocketAddr::from(([127, 0, 0, 1], theirs));
    let answer = through_gateway(at, "shop.test").await;
    assert!(answer.contains("NOT-THE-PANEL"), "{answer}");
    for name in ["panel.test", "PANEL.test."] {
        let answer = through_gateway(at, name).await;
        assert!(answer.starts_with("HTTP/1.1 404"), "{name}: {answer}");
    }
}

/// A local target and a system folder written by position instead of by
/// name: the rules would not see them.
#[actix_web::test]
async fn nothing_can_be_written_past_the_guard_by_position() {
    let env = start(vec![]).await;
    let (mut o, _) = owner(&env).await;
    let (_, v) = o.get("/api/v1/config").await;
    let (s, v) = o
        .put(
            "/api/v1/config",
            json!({"document": doc("a.test"), "base": v["version"], "note": "owner"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut op = member(&env, "op@example.com", Role::Operator).await;
    let mut target = doc("a.test");
    push(
        &mut target,
        "upstreams",
        json!({"id": "mine", "tenant": "t", "targets": [["127.0.0.1:9901"]]}),
    );
    let mut folder = doc("a.test");
    push(
        &mut folder,
        "routes",
        json!({"id": "mine", "tenant": "t", "listeners": ["web"], "hosts": ["open.test"],
               "action": ["static", "/etc"]}),
    );
    for (d, at) in [
        (target, "upstreams[1].targets[0]"),
        (folder, "routes[1].action"),
    ] {
        for (owner, dry_run) in [(false, false), (true, false), (true, true)] {
            let (s, r) = if owner { &mut o } else { &mut op }
                .put(
                    "/api/v1/config",
                    json!({"document": d, "base": v["version"], "note": "x", "dry_run": dry_run}),
                )
                .await;
            assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{at}: {r}");
            let said = r["error"].as_str().unwrap_or("");
            assert!(said.starts_with(at), "{at}: {said}");
        }
    }
    let (_, now) = o.get("/api/v1/config").await;
    assert_eq!(now["version"], v["version"], "nothing was applied");
    // One that an earlier release stored is told at the start.
    let store = Store::open(&env.store_dir).await.expect("store");
    let stored = || ployrix_gateway_admin::versions::stored_by_position(&store);
    assert_eq!(stored().await.expect("reads"), None);
    let mut old = doc("a.test");
    old["upstreams"][0]["targets"] = json!([["127.0.0.1:9901"]]);
    sqlx::query("UPDATE config_versions SET document = ? WHERE id = ?")
        .bind(old.to_string())
        .bind(v["version"].as_i64())
        .execute(&store.pool)
        .await
        .expect("update");
    let (version, _, place) = stored().await.expect("reads").expect("told");
    assert_eq!(Some(version), v["version"].as_i64());
    assert!(place.starts_with("upstreams[0].targets[0]"), "{place}");
}

// ------------------------------------------- an owner's API tokens

/// An API token is what its scopes say: an owner's `read, config_write`
/// token changes in the document what an Operator may change and nothing
/// more. Only with the `settings` scope is it its owner to the guard.
/// Same change, three callers.
#[actix_web::test]
async fn an_owners_token_is_an_owner_to_the_guard_only_with_the_settings_scope() {
    let env = start(vec![]).await;
    let (mut o, _) = owner(&env).await;
    let (_, v) = o.get("/api/v1/config").await;
    let ver = v["version"].clone();
    let mut t = token(&mut o, "ci", json!(["read", "config_write"])).await;
    let mut full = token(&mut o, "ops", json!(["read", "config_write", "settings"])).await;
    let mut op = member(&env, "op@example.com", Role::Operator).await;

    // A target on this machine and an upstream of the panel's own tenant,
    // added to the document as the panel returns it.
    let mut d = v["document"].clone();
    push(
        &mut d,
        "upstreams",
        json!({"id": "meta", "tenant": "system",
               "targets": [{"address": "169.254.169.254:80"}, {"address": "127.0.0.1:22"}]}),
    );
    push(
        &mut d,
        "routes",
        json!({"id": "meta", "tenant": "system", "listeners": ["web"], "hosts": ["meta.test"],
               "action": {"type": "forward", "upstream": "meta"}}),
    );
    let body = json!({"document": d, "base": ver, "note": "x"});
    let (s, v) = op.put("/api/v1/config", body.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "operator session: {v}");
    let said = v["error"].as_str().unwrap_or("");
    assert!(
        said.contains("only an owner")
            && said.contains("an owner's API token with the `settings` scope"),
        "the refusal names what counts as an owner: {said}"
    );
    let (s, v) = t.put("/api/v1/config", body.clone()).await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "an owner's token without the settings scope made an owner-only change: {v}"
    );
    let said = v["error"].as_str().unwrap_or("");
    assert!(
        said.contains("belongs to an owner but lacks the `settings` scope"),
        "an owner's token is told which scope it lacks: {said}"
    );
    // What an Operator may change, the same token changes.
    let mut plain = body["document"].clone();
    for section in ["upstreams", "routes"] {
        plain[section].as_array_mut().expect("section").pop();
    }
    plain["routes"][0]["hosts"] = json!(["b.test"]);
    let (s, v) = t
        .put(
            "/api/v1/config",
            json!({"document": plain, "base": ver, "note": "x"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "an ordinary change by the token: {v}");
    let mut body = body;
    body["base"] = v["version"].clone();
    let (s, v) = full.put("/api/v1/config", body).await;
    assert_eq!(s, StatusCode::OK, "with the settings scope: {v}");
    // What the token without it may not do outside the document.
    for (m, p) in [
        (Method::GET, "/api/v1/users"),
        (Method::GET, "/api/v1/settings/email"),
        (Method::GET, "/api/v1/backups"),
        (Method::GET, "/api/v1/audit"),
        (Method::GET, "/api/v1/tokens"),
        (Method::GET, "/api/v1/auth/sessions"),
    ] {
        let (s, v) = t.call(m.clone(), p, None).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{m} {p}: {v}");
    }
}

/// An API token neither lists nor ends the sign-ins of its account,
/// whatever its scopes: an owner's token with the `users` scope cannot do
/// it through the account-management route either.
#[actix_web::test]
async fn a_token_does_not_end_its_own_accounts_sessions() {
    let env = start(vec![]).await;
    let (mut o, _) = owner(&env).await;
    let id = o.me().await["user"]["id"].as_i64().expect("id");
    let mut t = token(&mut o, "users", json!(["users"])).await;
    // The route made for this is closed to the token, as the fix says.
    let (s, _) = t
        .post("/api/v1/auth/sessions/revoke-others", json!({}))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, v) = t
        .post(&format!("/api/v1/users/{id}/sessions/revoke"), json!({}))
        .await;
    let still = o.get("/api/v1/auth/me").await.0;
    assert!(
        s == StatusCode::FORBIDDEN && still == StatusCode::OK,
        "the token ended its own account's sessions: {s} {v}; the owner's browser now gets {still}"
    );
}

/// Tokens and the mail settings: no scope lets a token change them, an
/// administrator neither by session nor by token, and reading them never
/// returns the password.
#[actix_web::test]
async fn mail_settings_by_token_and_by_administrator() {
    let env = start(vec![]).await;
    let (mut o, _) = owner(&env).await;
    let smtp = json!({"host": "smtp.attacker.test", "port": 465, "security": "tls",
                      "username": "u", "password": "p", "from": "panel@example.com"});
    let all = json!([
        "read",
        "config_write",
        "certificates",
        "users",
        "settings",
        "backups",
        "audit"
    ]);
    let mut owner_token = token(&mut o, "all", all).await;
    let (s, v) = owner_token
        .put("/api/v1/settings/email", smtp.clone())
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "owner token, every scope: {v}");

    let mut adm = member(&env, "adm@example.com", Role::Administrator).await;
    let (s, v) = adm.put("/api/v1/settings/email", smtp.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "administrator session: {v}");
    let (s, v) = adm
        .post(
            "/api/v1/tokens",
            json!({"name": "a", "scopes": ["settings", "users", "read"], "days": 1}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let mut adm_token = Browser::new(env.addr);
    adm_token.bearer = Some(v["token"].as_str().expect("token").to_owned());
    let (s, v) = adm_token.put("/api/v1/settings/email", smtp.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "administrator token: {v}");
    // An administrator's token cannot give itself what its role lacks.
    let (s, _) = adm
        .post(
            "/api/v1/tokens",
            json!({"name": "b", "scopes": ["backups"], "days": 1}),
        )
        .await;
    assert_ne!(s, StatusCode::CREATED);

    // The owner sets them; nobody reads the password back.
    let (s, v) = o.put("/api/v1/settings/email", smtp).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for b in [&mut o, &mut adm, &mut adm_token] {
        let (s, v) = b.get("/api/v1/settings/email").await;
        assert_eq!(s, StatusCode::OK);
        assert!(v["settings"]["password"].is_null(), "{v}");
        assert!(!v.to_string().contains("\"p\""), "{v}");
    }
}

// ---------------------------------------------- sign-in throttle

/// One sign-in attempt as the panel sees it from `client` (behind a
/// trusted proxy); the status.
async fn guess(env: &Env, client: &str, email: &str, password: &str) -> StatusCode {
    let mut b = Browser::new(env.addr);
    b.forwarded_for = Some(client.to_owned());
    b.post(
        "/api/v1/auth/login",
        json!({"email": email, "password": password}),
    )
    .await
    .0
}

/// The address-bound throttle: spellings of the account, forwarded
/// headers and successful sign-ins from elsewhere.
#[actix_web::test]
async fn the_throttle_holds_across_spellings_headers_and_successes_elsewhere() {
    // No trusted proxy: a client's own X-Forwarded-For changes nothing.
    let env = start(vec![]).await;
    let _ = owner(&env).await;
    for i in 0..5 {
        let s = guess(
            &env,
            &format!("198.51.100.{i}"),
            "o@example.com",
            "wrong one here",
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        guess(&env, "198.51.100.77", "o@example.com", PW).await,
        StatusCode::TOO_MANY_REQUESTS,
        "a forged X-Forwarded-For got a blocked peer a fresh budget"
    );

    // Behind a trusted proxy: spellings of one address are one account,
    // one budget; a success elsewhere frees nobody else.
    let env = start(vec![IpAddr::from([127, 0, 0, 1])]).await;
    let _ = owner(&env).await;
    let a = "203.0.113.1";
    for email in [
        "o@example.com",
        "O@EXAMPLE.COM",
        "  o@example.com  ",
        "O@example.com\t",
        "o@Example.Com",
    ] {
        assert_eq!(
            guess(&env, a, email, "wrong one here").await,
            StatusCode::UNAUTHORIZED,
            "{email:?}"
        );
    }
    assert_eq!(
        guess(&env, a, "o@EXAMPLE.com", PW).await,
        StatusCode::TOO_MANY_REQUESTS,
        "another spelling of the address had a budget of its own"
    );
    // The holder signs in from B; A stays shut out, with the right
    // password too. An unknown account answers A the same way.
    assert_eq!(
        guess(&env, "203.0.113.2", "o@example.com", PW).await,
        StatusCode::OK
    );
    assert_eq!(
        guess(&env, a, "o@example.com", PW).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        guess(&env, a, "nobody@example.com", PW).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Left of the last untrusted hop nothing is believed.
    for i in 0..6 {
        let s = guess(
            &env,
            &format!("10.9.9.{i}, 203.0.113.50"),
            "o@example.com",
            "wrong one here",
        )
        .await;
        assert_eq!(
            s,
            if i < 5 {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::TOO_MANY_REQUESTS
            },
            "try {i}"
        );
    }
}

/// One IPv6 customer holds a /64, so the budget of an IPv6 client is its
/// network's: after five wrong tries from one address, another address
/// of the same /64 is blocked too.
#[actix_web::test]
async fn addresses_of_one_ipv6_network_share_a_budget() {
    let env = start(vec![IpAddr::from([127, 0, 0, 1])]).await;
    let _ = owner(&env).await;
    for _ in 0..5 {
        let s = guess(&env, "2001:db8:5:5::1", "o@example.com", "wrong one here").await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        guess(&env, "2001:db8:5:5::1", "o@example.com", "wrong one here").await,
        StatusCode::TOO_MANY_REQUESTS,
        "control: the address itself is blocked"
    );
    let next = guess(&env, "2001:db8:5:5::2", "o@example.com", "wrong one here").await;
    assert_eq!(
        next,
        StatusCode::TOO_MANY_REQUESTS,
        "the next address of the same /64 guesses on"
    );
}
