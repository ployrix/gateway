//! Read commands for what the panel and the terminal show and the
//! command line had no word for: upstream health, the topology tree, the
//! cache's answers, a stored version, the panel's settings, accounts and
//! tokens. (Backups are `backup …` on the panel's host.)

use super::{Failure, Opts, exit, plain, utc, write_new};
use crate::client::{Client, json_line, sanitize};
use crate::topology;
use http::Method;
use serde_json::{Value, json};

fn arr(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

fn time(v: &Value) -> String {
    v.as_i64().map_or_else(|| plain(v), utc)
}

/// `upstream list`: every target of every upstream with its health and
/// responses by class, as the running gateway reports them.
pub(super) async fn upstreams(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let s = c.ok(Method::GET, "/api/v1/gateway/status", None).await?;
    if o.json {
        println!("{}", json_line(&s["upstreams"]));
        return Ok(exit::OK);
    }
    println!(
        "{:<24} {:<36} {:<9} {:>8} {:>8} {:>8}",
        "UPSTREAM", "TARGET", "HEALTH", "2XX", "4XX", "5XX"
    );
    let (mut down, mut unchecked) = (0, 0);
    for u in arr(&s["upstreams"]) {
        let id = plain(&u["id"]);
        let targets: Vec<&Value> = arr(&u["targets"]).collect();
        if targets.is_empty() {
            println!("{id:<24} {:<36} {:<8}", "no target", "-");
        }
        for t in targets {
            let name = match (&t["name"], &t["address"]) {
                (Value::String(n), a) => format!("{} ({})", sanitize(n), plain(a)),
                (_, a) => plain(a),
            };
            let health = crate::topology::target_health(t);
            down += usize::from(matches!(health, Some("unhealthy" | "failing") | None));
            unchecked += usize::from(health == Some("unchecked"));
            println!(
                "{id:<24} {name:<36} {:<9} {:>8} {:>8} {:>8}",
                match health {
                    Some("healthy") => "healthy",
                    Some("unchecked") => "unchecked",
                    Some("failing") => "FAILING",
                    _ => "DOWN",
                },
                plain(&t["responses"]["2xx"]),
                plain(&t["responses"]["4xx"]),
                plain(&t["responses"]["5xx"]),
            );
        }
    }
    if down > 0 {
        println!("{down} target(s) down");
    }
    if unchecked > 0 {
        println!(
            "{unchecked} target(s) unchecked: their upstream has no health check, so nothing is known until a request fails"
        );
    }
    Ok(exit::OK)
}

/// `topology`: listener → host → route → middlewares → upstream →
/// targets, drawn from the configuration and the gateway's health (the
/// terminal's Topology screen, from the same reads).
pub(super) async fn topology(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let config = c.ok(Method::GET, "/api/v1/config", None).await?;
    // Without the gateway's status the structure is still drawn.
    let status = match c.ok(Method::GET, "/api/v1/gateway/status", None).await {
        Ok(s) => s,
        Err(e) => json!({"error": e.to_string()}),
    };
    let v = json!({"config": config, "status": status});
    let lines = topology::lines(&v);
    if o.json {
        let out: Vec<Value> = lines
            .iter()
            .map(|l| {
                json!({"depth": l.depth, "text": l.text, "state": match l.tone {
                    topology::Tone::Ok => "ok",
                    topology::Tone::Bad => "bad",
                    topology::Tone::Warn => "warn",
                    topology::Tone::Muted => "muted",
                    topology::Tone::Plain => "plain",
                }})
            })
            .collect();
        println!("{}", json_line(&Value::Array(out)));
        return Ok(exit::OK);
    }
    println!("{}", topology::note(&v));
    for l in &lines {
        println!("{}", topology::indented(l));
    }
    Ok(exit::OK)
}

/// `cache stats`: what the cache answered (HIT, STALE, REVALIDATED, MISS,
/// BYPASS), for every tenant and host or for one.
pub(super) async fn cache_stats(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let mut q = Vec::new();
    if let Some(t) = &o.tenant {
        q.push(format!("tenant={}", super::url_part(t)));
    }
    if let Some(h) = &o.host {
        q.push(format!("host={}", super::url_part(h)));
    }
    let path = if q.is_empty() {
        "/api/v1/cache/stats".to_owned()
    } else {
        format!("/api/v1/cache/stats?{}", q.join("&"))
    };
    let v = c.ok(Method::GET, &path, None).await?;
    if o.json {
        println!("{}", json_line(&v));
        return Ok(exit::OK);
    }
    let mut rows = Vec::new();
    flatten("", &v, &mut rows);
    if rows.is_empty() {
        println!("the cache has answered nothing yet");
    }
    for (k, val) in rows {
        println!("{k:<48} {val}");
    }
    Ok(exit::OK)
}

/// Leaves of a JSON value as `a.b.c  value` lines.
fn flatten(prefix: &str, v: &Value, out: &mut Vec<(String, String)>) {
    let key = |k: &str| {
        if prefix.is_empty() {
            sanitize(k)
        } else {
            format!("{prefix}.{}", sanitize(k))
        }
    };
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                flatten(&key(k), x, out);
            }
        }
        Value::Array(a) if a.iter().any(|x| x.is_object() || x.is_array()) => {
            for (i, x) in a.iter().enumerate() {
                flatten(&key(&i.to_string()), x, out);
            }
        }
        other => out.push((prefix.to_owned(), plain(other))),
    }
}

/// `config show <version>`: a stored version's document (secrets hidden
/// unless the token may write the configuration), to the screen or to a
/// new private file.
pub(super) async fn config_show(c: &Client, o: &Opts, version: i64) -> Result<u8, Failure> {
    let v = c
        .ok(
            Method::GET,
            &format!("/api/v1/config/versions/{version}"),
            None,
        )
        .await?;
    let text = serde_json::to_string_pretty(&v["document"])
        .map_err(|e| Failure(exit::ERROR, e.to_string()))?;
    if let Some(p) = &o.output {
        write_new(p, format!("{text}\n").as_bytes())?;
        if !o.json {
            println!("wrote version {version} to {}", p.display());
        }
        return Ok(exit::OK);
    }
    println!(
        "{}",
        text.split('\n')
            .map(sanitize)
            .collect::<Vec<_>>()
            .join("\n")
    );
    Ok(exit::OK)
}

/// `settings show`: the panel's version and update state, and every
/// module with its state.
pub(super) async fn settings(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let system = c.ok(Method::GET, "/api/v1/system", None).await?;
    let modules = c.ok(Method::GET, "/api/v1/modules", None).await?;
    if o.json {
        println!(
            "{}",
            json_line(&json!({"system": system, "modules": modules}))
        );
        return Ok(exit::OK);
    }
    for k in [
        "panel_version",
        "installed_version",
        "managed",
        "sources",
        "status",
    ] {
        if let Some(x) = system.get(k).filter(|x| !x.is_null()) {
            let value = match x {
                Value::Bool(b) => if *b { "yes" } else { "no" }.to_owned(),
                Value::String(s) => sanitize(&s.replace('_', " ")),
                other => plain(other),
            };
            println!("{:<20} {value}", k.replace('_', " "));
        }
    }
    println!();
    println!("{:<24} STATE", "MODULE");
    for m in arr(&modules["modules"]) {
        let state = ["state", "enabled"]
            .iter()
            .find_map(|k| m.get(*k).filter(|x| !x.is_null()))
            .map_or("-".into(), |x| match x {
                Value::Bool(b) => if *b { "on" } else { "off" }.to_owned(),
                other => plain(other).replace('_', " "),
            });
        println!("{:<24} {state}", plain(&m["id"]));
    }
    Ok(exit::OK)
}

/// `security users`: the panel's accounts (needs the users permission).
pub(super) async fn users(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let v = c.ok(Method::GET, "/api/v1/users", None).await?;
    if o.json {
        println!("{}", json_line(&v));
        return Ok(exit::OK);
    }
    println!(
        "{:<36} {:<10} {:<14} {:<9} CREATED (UTC)",
        "EMAIL", "ROLE", "SECOND FACTOR", "STATE"
    );
    for u in arr(&v) {
        println!(
            "{:<36} {:<10} {:<14} {:<9} {}",
            plain(&u["email"]),
            plain(&u["role"]),
            if u["mfa_enabled"].as_bool() == Some(true) {
                "yes"
            } else {
                "NO"
            },
            if u["disabled"].as_bool() == Some(true) {
                "disabled"
            } else if u["password_breached"].as_bool() == Some(true) {
                "BREACHED"
            } else {
                "active"
            },
            time(&u["created_at"]),
        );
    }
    Ok(exit::OK)
}

/// `security tokens`: API tokens by name, scopes and expiry (a token's
/// secret is never shown again after it was made).
pub(super) async fn tokens(c: &Client, o: &Opts) -> Result<u8, Failure> {
    let v = c.ok(Method::GET, "/api/v1/tokens", None).await?;
    if o.json {
        println!("{}", json_line(&v));
        return Ok(exit::OK);
    }
    println!(
        "{:<24} {:<28} {:<18} {:<18} {:<26} SCOPES",
        "NAME", "OWNER", "EXPIRES (UTC)", "LAST USED (UTC)", "STATE"
    );
    for t in arr(&v) {
        let scopes = arr(&t["scopes"]).map(plain).collect::<Vec<_>>().join(",");
        println!(
            "{:<24} {:<28} {:<18} {:<18} {:<26} {}",
            plain(&t["name"]),
            plain(&t["owner"]),
            time(&t["expires_at"]),
            time(&t["last_used_at"]),
            if t["revoked_at"].is_null() {
                "active".to_owned()
            } else {
                format!("revoked {}", time(&t["revoked_at"]))
            },
            scopes
        );
    }
    Ok(exit::OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaves_are_flattened_with_their_path() {
        let mut out = Vec::new();
        flatten(
            "",
            &json!({"t": {"example.com": {"hit": 3, "miss": 1}}, "list": [1, 2]}),
            &mut out,
        );
        assert_eq!(
            out,
            vec![
                ("list".to_owned(), "[1,2]".to_owned()),
                ("t.example.com.hit".to_owned(), "3".to_owned()),
                ("t.example.com.miss".to_owned(), "1".to_owned()),
            ]
        );
    }
}
