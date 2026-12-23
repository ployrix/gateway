//! Pure request and document builders behind the management center's
//! workflows. Each one turns form fields (or an edited text) into a request
//! for a planning endpoint or into a changed copy of the configuration
//! document; the API validates every result before anything is offered to
//! apply. Nothing here talks to the network or the terminal.

use ployrix_gateway_admin::client::sanitize;
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};

/// Form fields: label and value.
pub type Fields = [(&'static str, String)];

fn get(fields: &Fields, i: usize) -> &str {
    fields.get(i).map_or("", |(_, v)| v.trim())
}

fn arr(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

fn csv_list(x: &str) -> Vec<String> {
    x.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect()
}

fn yes_no(x: &str, what: &str, default: bool) -> Result<bool, String> {
    match x.trim().to_ascii_lowercase().as_str() {
        "" => Ok(default),
        "yes" | "y" | "on" => Ok(true),
        "no" | "n" | "off" => Ok(false),
        other => Err(format!("{what}: yes or no, not {}", sanitize(other))),
    }
}

/// A yes or no answer of a form (empty: no).
pub fn yes_no_answer(x: &str) -> Result<bool, String> {
    yes_no(x, "answer", false)
}

fn number<T: std::str::FromStr>(x: &str, what: &str) -> Result<T, String> {
    x.trim()
        .parse()
        .map_err(|_| format!("{what}: {} is not a number", sanitize(x)))
}

/// A path segment for the API's URL: names are checked by the server, but
/// nothing reaches the path that could change it.
pub fn segment(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Containers: label-free routing and the label builder.

/// Fields of "route a container" (the domain engine with the container's
/// address as a new target).
pub const CONTAINER_ROUTE_FIELDS: [&str; 6] = [
    "Domain",
    "Canonical name: www, apex or none",
    "HTTPS: yes or no",
    "Redirect status: 301, 302, 307 or 308",
    "Container port",
    "Network (the container's address on it), or name (its container name)",
];

/// Choices of a container route form, field by field.
pub fn container_route_choices(c: &Value) -> Vec<Vec<String>> {
    let ports: Vec<String> = arr(&c["ports"])
        .filter_map(Value::as_u64)
        .map(|p| p.to_string())
        .collect();
    let mut networks: Vec<String> = c["networks"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, ip)| ip.is_string())
        .map(|(n, _)| n.clone())
        .collect();
    networks.push("name".into());
    vec![
        Vec::new(),
        ["www", "apex", "none"].map(String::from).to_vec(),
        ["yes", "no"].map(String::from).to_vec(),
        ["308", "301", "302", "307"].map(String::from).to_vec(),
        ports,
        networks,
    ]
}

/// The upstream target for a container, as the panel offers them
/// (`lib/containers.ts`): `address:port` on one of its networks, or
/// `name:port` (which resolves only on a user-defined network the gateway
/// shares with it).
pub fn container_target(c: &Value, network: &str, port: &str) -> Result<String, String> {
    let port: u16 = number(port, "the port")?;
    if port == 0 {
        return Err("the port is 1 to 65535".into());
    }
    match network.trim() {
        "" | "name" => {
            let name = c["name"].as_str().unwrap_or_default();
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            {
                return Err("this container's name is not a host name; pick a network".into());
            }
            Ok(format!("{name}:{port}"))
        }
        n => match &c["networks"][n] {
            Value::String(ip) if ip.contains(':') => Ok(format!("[{ip}]:{port}")),
            Value::String(ip) if !ip.is_empty() => Ok(format!("{ip}:{port}")),
            Value::Null if c["networks"].get(n).is_some() => Err(format!(
                "the container has no address on network {}",
                sanitize(n)
            )),
            _ => Err(format!("the container is not on network {}", sanitize(n))),
        },
    }
}

/// The `POST /domains/plan` request routing a domain to a container: the
/// same request as the domain wizard with a new target.
pub fn container_domain_request(c: &Value, fields: &Fields) -> Result<Value, String> {
    let target = container_target(c, get(fields, 5), get(fields, 4))?;
    let wizard: Vec<(&'static str, String)> = vec![
        ("", get(fields, 0).to_owned()),
        ("", get(fields, 1).to_owned()),
        ("", get(fields, 2).to_owned()),
        ("", get(fields, 3).to_owned()),
        ("", String::new()),
        ("", target),
    ];
    let r = super::domain_request(&wizard)?;
    if r["domain"].as_str().is_none_or(str::is_empty) {
        return Err("give the domain, such as shop.example.com".into());
    }
    Ok(r)
}

/// The domain engine's plan (`POST /domains/plan`) turned into a redirect:
/// its routes for the domain (`domain-<name>`, `-to-https`, `-alias`)
/// become one route answering every name of the domain, on plain HTTP and
/// (with HTTPS) on HTTPS, with `action`, a single hop to the URL. The
/// listeners, the conflict checks and the certificate stay the engine's;
/// the stand-in upstream it made for a configuration without one is taken
/// away. Returns the document and what it does, in plain words.
pub fn domain_as_redirect(
    planned: &Value,
    request: &Value,
    action: Value,
    stand_in: bool,
    plan_notes: &[String],
) -> Result<(Value, Vec<String>), String> {
    if !planned.is_object() {
        return Err("the domain plan returned no configuration".into());
    }
    let given = request["domain"]
        .as_str()
        .unwrap_or_default()
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let apex = given.strip_prefix("www.").unwrap_or(&given).to_owned();
    let (canonical, alias) = match request["canonical"].as_str() {
        Some("www") => (format!("www.{apex}"), Some(apex.clone())),
        Some("none") => (given.clone(), None),
        _ => (apex.clone(), Some(format!("www.{apex}"))),
    };
    let base = format!("domain-{}", canonical.replace('.', "-"));
    let mut doc = planned.clone();
    let routes = doc["routes"]
        .as_array_mut()
        .ok_or("the planned configuration has no routes")?;
    let at = routes
        .iter()
        .position(|r| r["id"] == base.as_str())
        .ok_or_else(|| format!("the plan made no route {base}"))?;
    let tenant = routes[at]["tenant"].clone();
    let https = request["https"] == true;
    let listeners: Vec<Value> = arr(&planned["listeners"])
        .filter(|l| l["protocol"] == "http" || (https && l["protocol"] == "https"))
        .filter_map(|l| l["name"].as_str().map(|n| json!(n)))
        .collect();
    let mut hosts = vec![json!(canonical)];
    hosts.extend(alias.iter().map(|a| json!(a)));
    let to = action["to"].as_str().unwrap_or_default().to_owned();
    let status = action["status"].as_u64().unwrap_or(302);
    let keep = action["keep_query"] == true;
    routes[at] = json!({"id": base, "tenant": tenant, "listeners": listeners,
                        "hosts": hosts, "action": action});
    let extra = [format!("{base}-to-https"), format!("{base}-alias")];
    routes.retain(|r| !extra.iter().any(|x| r["id"] == x.as_str()));
    if stand_in && let Some(ups) = doc["upstreams"].as_array_mut() {
        ups.retain(|u| u["id"] != base.as_str());
    }
    let names: Vec<String> = std::iter::once(canonical).chain(alias).collect();
    let scheme = if https { "http(s)" } else { "http" };
    let mut notes = vec![format!(
        "{} → {} ({status}, one hop; {})",
        names
            .iter()
            .map(|n| format!("{scheme}://{n}/…"))
            .collect::<Vec<_>>()
            .join(" and "),
        sanitize(&to),
        if keep {
            "the query string is appended"
        } else {
            "the path and query are not kept"
        }
    )];
    notes.extend(
        plan_notes
            .iter()
            .filter(|n| n.starts_with("certificate"))
            .cloned(),
    );
    Ok((doc, notes))
}

/// The forward route a domain plan made for `domain` (or its `www.` name):
/// the route the application preset step is offered for.
pub fn forward_route_for(doc: &Value, domain: &str) -> Option<String> {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let www = format!("www.{domain}");
    arr(&doc["routes"])
        .filter(|r| r["action"]["type"] == "forward")
        .find(|r| {
            arr(&r["hosts"])
                .filter_map(Value::as_str)
                .any(|h| h == domain || h == www)
        })
        .and_then(|r| r["id"].as_str())
        .map(str::to_owned)
}

/// Fields of the label builder.
pub const LABEL_FIELDS: [&str; 8] = [
    "Hosts (comma-separated)",
    "Container port (empty: its only exposed one)",
    "Path prefix (empty: /)",
    "Strip the path prefix: yes or no",
    "TLS: auto, acme, file or off",
    "Docker network (when it has several)",
    "Compression: yes or no",
    "Browser cache: none, static or wordpress",
];

/// Choices of the label builder for a container (or none, for a typed
/// service).
pub fn label_choices(c: Option<&Value>) -> Vec<Vec<String>> {
    let ports: Vec<String> = c
        .map(|c| {
            arr(&c["ports"])
                .filter_map(Value::as_u64)
                .map(|p| p.to_string())
                .collect()
        })
        .unwrap_or_default();
    let networks: Vec<String> = c
        .and_then(|c| c["networks"].as_object())
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    vec![
        Vec::new(),
        ports,
        Vec::new(),
        ["no", "yes"].map(String::from).to_vec(),
        ["auto", "acme", "file", "off"].map(String::from).to_vec(),
        networks,
        ["no", "yes"].map(String::from).to_vec(),
        ["none", "static", "wordpress"].map(String::from).to_vec(),
    ]
}

/// The `POST /containers/labels` request; the grammar and its checks are
/// the API's (`admin::labels`).
pub fn labels_request(fields: &Fields) -> Result<Value, String> {
    let hosts = csv_list(get(fields, 0));
    if hosts.is_empty() {
        return Err("give at least one host name".into());
    }
    let mut r = json!({"hosts": hosts});
    if !get(fields, 1).is_empty() {
        let p: u16 = number(get(fields, 1), "the port")?;
        r["port"] = json!(p);
    }
    if !get(fields, 2).is_empty() {
        r["path"] = json!(get(fields, 2));
    }
    r["strip_path"] = json!(yes_no(get(fields, 3), "strip the path", false)?);
    let tls = match get(fields, 4).to_ascii_lowercase().as_str() {
        "" => "auto".to_owned(),
        t @ ("auto" | "acme" | "file" | "off") => t.to_owned(),
        other => return Err(format!("TLS {}: auto, acme, file or off", sanitize(other))),
    };
    r["tls"] = json!(tls);
    if !get(fields, 5).is_empty() {
        r["network"] = json!(get(fields, 5));
    }
    r["compress"] = json!(yes_no(get(fields, 6), "compression", false)?);
    let cache = match get(fields, 7).to_ascii_lowercase().as_str() {
        "" => "none".to_owned(),
        c @ ("none" | "static" | "wordpress") => c.to_owned(),
        other => {
            return Err(format!(
                "browser cache {}: none, static or wordpress",
                sanitize(other)
            ));
        }
    };
    r["cache"] = json!(cache);
    Ok(r)
}

/// The label builder's answer as lines to read and copy: the labels, the
/// Compose `labels:` snippet and the `docker run` arguments. The snippets
/// are shown exactly as the API wrote them (no added indentation), so a
/// selection copies text that pastes as it is.
pub fn labels_view(answer: &Value) -> Vec<String> {
    let mut out = vec!["Labels".to_owned()];
    for (k, v) in answer["labels"].as_object().into_iter().flatten() {
        out.push(format!(
            "  {}={}",
            sanitize(k),
            sanitize(v.as_str().unwrap_or_default())
        ));
    }
    out.push(String::new());
    out.push("── Compose: paste under the service ──".into());
    out.extend(
        answer["compose"]
            .as_str()
            .unwrap_or_default()
            .lines()
            .map(sanitize),
    );
    out.push(String::new());
    out.push("── docker run: add to the command ──".into());
    out.extend(
        answer["docker_run"]
            .as_str()
            .unwrap_or_default()
            .lines()
            .map(sanitize),
    );
    out.push(String::new());
    out.push("Nothing changed on the container: add the labels to the service and".into());
    out.push("recreate it (docker compose up -d) when you choose.".into());
    out
}

// ---------------------------------------------------------------------------
// Folder picker: `GET /browse/roots`, `GET /browse`.

/// The `GET /browse` path for folder `rel` below root number `root`.
pub fn browse_path(root: usize, rel: &str) -> String {
    let enc: String = rel
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~/".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    format!("/api/v1/browse?root={root}&path={enc}")
}

// ---------------------------------------------------------------------------
// Routes: the full route form.

/// Index of a route form field.
/// (0-5: id, hosts, path prefix, upstream, tenant, listeners.)
pub mod rf {
    pub const UPSTREAM: usize = 3;
    pub const ACTION: usize = 6;
    pub const ROOT: usize = 7;
    pub const STATUS: usize = 8;
    /// The `redirect` action's URL and whether it keeps the query.
    pub const TO: usize = 9;
    pub const KEEP_QUERY: usize = 10;
    pub const RETRY: usize = 11;
    pub const RETRY_ON: usize = 12;
    pub const MIRROR: usize = 13;
    pub const MIRROR_PERCENT: usize = 14;
    pub const RATE: usize = 15;
    pub const WAF: usize = 16;
    pub const HEADERS: usize = 17;
}

/// The actions the route form builds; other kinds (php, ai) are kept as
/// they are and edited in the advanced editor.
pub const ROUTE_ACTIONS: [&str; 5] = ["forward", "static", "redirect_https", "redirect", "respond"];

/// The statuses the Status field offers for an action: the redirect
/// statuses for the two redirects, and for `respond` common answers that
/// are not redirects (a respond route sends no `Location`, so the API
/// refuses 3xx there).
pub fn status_choices(action: &str) -> Vec<String> {
    let list: &[&str] = match action.trim().to_ascii_lowercase().as_str() {
        "redirect_https" => &["308", "301", "302", "307"],
        "redirect" => &["302", "301", "307", "308"],
        "respond" => &[
            "404", "403", "410", "421", "451", "500", "503", "200", "204",
        ],
        _ => &[],
    };
    list.iter().map(|x| (*x).to_owned()).collect()
}

/// `Name: value | Name: value` from a header map.
pub fn headers_text(m: &Value) -> String {
    m.as_object()
        .into_iter()
        .flatten()
        .map(|(k, v)| format!("{k}: {}", v.as_str().unwrap_or_default()))
        .collect::<Vec<_>>()
        .join(" | ")
}

/// A header map from `Name: value | Name: value`.
pub fn parse_headers(x: &str) -> Result<Map<String, Value>, String> {
    let mut out = Map::new();
    for part in x.split('|').map(str::trim).filter(|p| !p.is_empty()) {
        let Some((name, value)) = part.split_once(':') else {
            return Err(format!("header {}: write Name: value", sanitize(part)));
        };
        let name = name.trim();
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(format!("{} is not a header name", sanitize(name)));
        }
        out.insert(name.to_owned(), Value::String(value.trim().to_owned()));
    }
    Ok(out)
}

/// `connect, timeout=2000, 502` from a retry policy.
pub fn retry_on_text(r: &Value) -> String {
    let mut out = Vec::new();
    if r["on_connect_failure"] != false {
        out.push("connect".to_owned());
    }
    if r["on_timeout"] == true {
        out.push(match r["per_try_timeout_ms"].as_u64() {
            Some(ms) => format!("timeout={ms}"),
            None => "timeout".into(),
        });
    }
    out.extend(arr(&r["statuses"]).map(|s| s.to_string()));
    out.join(", ")
}

/// `average, burst[, period]` from a rate limit.
pub fn rate_text(r: &Value) -> String {
    if !r.is_object() {
        return String::new();
    }
    let mut t = format!("{}, {}", r["average"], r["burst"]);
    if let Some(p) = r["period_seconds"].as_u64().filter(|p| *p != 1) {
        t.push_str(&format!(", {p}"));
    }
    t
}

/// Values of the route form for `route` (the extra fields after the six
/// the form always had).
pub fn route_extra_values(route: Option<&Value>) -> [String; 12] {
    let Some(r) = route else {
        return [
            "forward".into(),
            String::new(),
            String::new(),
            String::new(),
            "no".into(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            "off".into(),
            String::new(),
        ];
    };
    let a = &r["action"];
    let retry = &r["retry"];
    let mirror = &r["mirror"];
    [
        a["type"].as_str().unwrap_or("forward").to_owned(),
        a["root"].as_str().unwrap_or_default().to_owned(),
        a["status"]
            .as_u64()
            .map(|s| s.to_string())
            .unwrap_or_default(),
        a["to"].as_str().unwrap_or_default().to_owned(),
        if a["keep_query"] == true { "yes" } else { "no" }.into(),
        if retry.is_object() {
            retry["attempts"].as_u64().unwrap_or(2).to_string()
        } else {
            String::new()
        },
        if retry.is_object() {
            retry_on_text(retry)
        } else {
            String::new()
        },
        mirror["upstream"].as_str().unwrap_or_default().to_owned(),
        mirror["percent"]
            .as_u64()
            .map(|p| p.to_string())
            .unwrap_or_default(),
        rate_text(&r["middlewares"]["rate_limit"]),
        r["waf"]["mode"].as_str().unwrap_or("off").to_owned(),
        headers_text(&r["middlewares"]["response_headers"]),
    ]
}

/// The route's middlewares object, made when missing.
fn middlewares_mut(route: &mut Value) -> &mut Map<String, Value> {
    if !route.get("middlewares").is_some_and(Value::is_object) {
        route["middlewares"] = json!({});
    }
    route["middlewares"]
        .as_object_mut()
        .expect("middlewares was just made an object")
}

/// Removes a middleware, and the middlewares object when it is left empty.
fn remove_middleware(route: &mut Value, key: &str) {
    let empty = match route.get_mut("middlewares").and_then(Value::as_object_mut) {
        Some(m) => {
            m.remove(key);
            m.is_empty()
        }
        None => false,
    };
    if empty && let Some(r) = route.as_object_mut() {
        r.remove("middlewares");
    }
}

fn remove_key(v: &mut Value, key: &str) {
    if let Some(o) = v.as_object_mut() {
        o.remove(key);
    }
}

/// Applies the action field (and its upstream, root or status) to `route`;
/// an unchanged kind keeps the action's other settings (path rewrite,
/// index files, fallback).
pub fn apply_action(route: &mut Value, fields: &Fields, new: bool) -> Result<(), String> {
    let kind = match get(fields, rf::ACTION).to_ascii_lowercase() {
        k if k.is_empty() => "forward".to_owned(),
        k => k,
    };
    let same = route["action"]["type"] == kind.as_str();
    let status = |x: &str| -> Result<Option<u16>, String> {
        if x.is_empty() {
            Ok(None)
        } else {
            number::<u16>(x, "the status").map(Some)
        }
    };
    match kind.as_str() {
        "forward" => {
            let u = get(fields, rf::UPSTREAM);
            if u.is_empty() {
                return Err(if new {
                    "a new route needs an upstream".into()
                } else {
                    "a forward route needs an upstream".into()
                });
            }
            if same {
                route["action"]["upstream"] = json!(u);
            } else {
                route["action"] = json!({"type": "forward", "upstream": u});
            }
        }
        "static" => {
            let root = get(fields, rf::ROOT);
            if root.is_empty() {
                return Err("a static route needs its root folder (Ctrl-O browses)".into());
            }
            if same {
                route["action"]["root"] = json!(root);
            } else {
                route["action"] = json!({"type": "static", "root": root});
            }
        }
        "redirect_https" => {
            let s = status(get(fields, rf::STATUS))?;
            if !same {
                route["action"] = json!({"type": "redirect_https"});
            }
            match s {
                Some(s) => route["action"]["status"] = json!(s),
                None => remove_key(&mut route["action"], "status"),
            }
        }
        "redirect" => {
            let to = get(fields, rf::TO);
            if to.is_empty() {
                return Err("a redirect route needs the URL it sends to (https://…)".into());
            }
            ployrix_gateway_config::check_redirect_url(to)
                .map_err(|why| format!("redirect to {}: {why}", sanitize(to)))?;
            let s = status(get(fields, rf::STATUS))?;
            if let Some(s) = s.filter(|s| ![301, 302, 307, 308].contains(s)) {
                return Err(format!("redirect status {s}: 301, 302, 307 or 308"));
            }
            let keep = yes_no(get(fields, rf::KEEP_QUERY), "keep the query", false)?;
            // The route's other settings stay; only the action is replaced.
            let mut a = json!({"type": "redirect", "to": to});
            if let Some(s) = s {
                a["status"] = json!(s);
            }
            if keep {
                a["keep_query"] = json!(true);
            }
            route["action"] = a;
        }
        "respond" => {
            let s = status(get(fields, rf::STATUS))?
                .ok_or("a respond route needs its status, such as 404")?;
            if ployrix_gateway_config::is_redirect_status(s) {
                return Err(format!(
                    "a respond route sends no Location, so {s} would redirect nowhere; choose the redirect action and give its URL"
                ));
            }
            // Its text stays when only the status changes.
            let body = route["action"]["body"].clone();
            route["action"] = json!({"type": "respond", "status": s});
            if same && body.is_string() {
                route["action"]["body"] = body;
            }
        }
        _ if same => {
            // A kind the form does not build (php, ai): kept, only its
            // folder follows the root field.
            let root = get(fields, rf::ROOT);
            if !root.is_empty() && route["action"].get("root").is_some() {
                route["action"]["root"] = json!(root);
            }
        }
        other => {
            return Err(format!(
                "action {}: forward, static, redirect_https, redirect or respond (other kinds: the advanced editor, E)",
                sanitize(other)
            ));
        }
    }
    Ok(())
}

/// Applies the retry, mirror, rate limit, WAF and response header fields;
/// what the fields do not name in each policy is kept.
pub fn apply_route_policies(route: &mut Value, fields: &Fields) -> Result<(), String> {
    // Retries.
    let attempts = get(fields, rf::RETRY);
    let on = get(fields, rf::RETRY_ON);
    if attempts.is_empty() {
        if !on.is_empty() {
            return Err("retry conditions need the number of attempts".into());
        }
        remove_key(route, "retry");
    } else {
        let n: u32 = number(attempts, "retry attempts")?;
        if !route.get("retry").is_some_and(Value::is_object) {
            route["retry"] = json!({});
        }
        let r = &mut route["retry"];
        r["attempts"] = json!(n);
        if !on.is_empty() {
            let mut statuses = Vec::new();
            let (mut connect, mut timeout, mut per_try) = (false, false, None);
            for t in csv_list(on) {
                let t = t.to_ascii_lowercase();
                if t == "connect" {
                    connect = true;
                } else if t == "timeout" {
                    timeout = true;
                } else if let Some(ms) = t.strip_prefix("timeout=") {
                    timeout = true;
                    per_try = Some(number::<u64>(ms, "the per-try timeout")?);
                } else {
                    statuses.push(number::<u16>(&t, "a retried status").map_err(|_| {
                        format!(
                            "retry on {}: connect, timeout, timeout=<ms> or a status such as 503",
                            sanitize(&t)
                        )
                    })?);
                }
            }
            r["on_connect_failure"] = json!(connect);
            r["on_timeout"] = json!(timeout);
            r["statuses"] = json!(statuses);
            if let Some(ms) = per_try {
                r["per_try_timeout_ms"] = json!(ms);
            }
        }
    }
    // Mirror.
    let mirror = get(fields, rf::MIRROR);
    if mirror.is_empty() {
        remove_key(route, "mirror");
    } else {
        let p: u32 = number(get(fields, rf::MIRROR_PERCENT), "the mirror share")?;
        if !route.get("mirror").is_some_and(Value::is_object) {
            route["mirror"] = json!({});
        }
        route["mirror"]["upstream"] = json!(mirror);
        route["mirror"]["percent"] = json!(p);
    }
    // Rate limit.
    let rate = get(fields, rf::RATE);
    if rate.is_empty() {
        remove_middleware(route, "rate_limit");
    } else {
        let parts = csv_list(rate);
        if !(2..=3).contains(&parts.len()) {
            return Err("rate limit: average, burst and optionally the period in seconds".into());
        }
        let avg: u32 = number(&parts[0], "the average")?;
        let burst: u32 = number(&parts[1], "the burst")?;
        let m = middlewares_mut(route);
        let mut r = m
            .get("rate_limit")
            .filter(|r| r.is_object())
            .cloned()
            .unwrap_or_else(|| json!({}));
        r["average"] = json!(avg);
        r["burst"] = json!(burst);
        match parts.get(2) {
            Some(p) => r["period_seconds"] = json!(number::<u32>(p, "the period")?),
            None => remove_key(&mut r, "period_seconds"),
        }
        m.insert("rate_limit".into(), r);
    }
    // WAF.
    match get(fields, rf::WAF).to_ascii_lowercase().as_str() {
        "" | "off" => {
            if route.get("waf").is_some_and(Value::is_object) {
                route["waf"]["mode"] = json!("off");
            }
        }
        m @ ("detect" | "block") => {
            if !route.get("waf").is_some_and(Value::is_object) {
                route["waf"] = json!({});
            }
            route["waf"]["mode"] = json!(m);
        }
        other => return Err(format!("WAF {}: off, detect or block", sanitize(other))),
    }
    // Response headers.
    let headers = parse_headers(get(fields, rf::HEADERS))?;
    if headers.is_empty() {
        remove_middleware(route, "response_headers");
    } else {
        middlewares_mut(route).insert("response_headers".into(), Value::Object(headers));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Upstreams.

/// Fields of the upstream form.
pub const UPSTREAM_FIELDS: [&str; 12] = [
    "ID",
    "Tenant",
    "Targets: address [weight], … (e.g. 10.0.0.5:8080 3, 10.0.0.6:8080)",
    "Load balancing: round_robin, least_connections, consistent_hash or strict_round_robin",
    "Health check path (empty: no active check)",
    "Health check interval ms (empty: 5000)",
    "Health check timeout ms (empty: 2000)",
    "Healthy / unhealthy thresholds (e.g. 1/2)",
    "Passive health: max failures / ejection s (e.g. 5/30; empty: built in)",
    "consistent_hash by: client, path, uri, header NAME, cookie NAME or query NAME",
    "Healthy statuses (e.g. 200 or 2xx, 401; empty: 200 to 399)",
    "Text a healthy answer contains (empty: any)",
];

/// Balancing choices, as the schema names them.
pub const BALANCING: [&str; 4] = [
    "round_robin",
    "least_connections",
    "consistent_hash",
    "strict_round_robin",
];

/// Form values for upstream `id` of `doc`, or for a new one (tenant taken
/// from the first upstream or route).
pub fn upstream_form(doc: &Value, id: Option<&str>) -> Option<Vec<(&'static str, String)>> {
    let values: [String; 12] = match id {
        Some(id) => {
            let u = arr(&doc["upstreams"]).find(|u| u["id"] == id)?;
            let hc = &u["health_check"];
            let ph = &u["passive_health"];
            let n = |v: &Value| v.as_u64().map(|x| x.to_string()).unwrap_or_default();
            [
                id.to_owned(),
                u["tenant"].as_str().unwrap_or_default().to_owned(),
                arr(&u["targets"])
                    .map(|t| match t["weight"].as_u64() {
                        Some(w) => format!("{} {w}", t["address"].as_str().unwrap_or_default()),
                        None => t["address"].as_str().unwrap_or_default().to_owned(),
                    })
                    .collect::<Vec<_>>()
                    .join(", "),
                u["balancing"].as_str().unwrap_or("round_robin").to_owned(),
                hc["path"].as_str().unwrap_or_default().to_owned(),
                n(&hc["interval_ms"]),
                n(&hc["timeout_ms"]),
                if hc.is_object()
                    && (hc.get("healthy_threshold").is_some()
                        || hc.get("unhealthy_threshold").is_some())
                {
                    format!(
                        "{}/{}",
                        hc["healthy_threshold"].as_u64().unwrap_or(1),
                        hc["unhealthy_threshold"].as_u64().unwrap_or(2)
                    )
                } else {
                    String::new()
                },
                if ph.is_object() {
                    format!(
                        "{}/{}",
                        ph["max_failures"].as_u64().unwrap_or(5),
                        ph["ejection_seconds"].as_u64().unwrap_or(30)
                    )
                } else {
                    String::new()
                },
                match &u["hash_by"] {
                    Value::Object(by) => by
                        .iter()
                        .map(|(k, v)| format!("{k} {}", v.as_str().unwrap_or_default()))
                        .collect(),
                    by => by.as_str().unwrap_or_default().to_owned(),
                },
                match &hc["expect_status"] {
                    Value::Number(n) => n.to_string(),
                    s => s.as_str().unwrap_or_default().to_owned(),
                },
                hc["expect_body"].as_str().unwrap_or_default().to_owned(),
            ]
        }
        None => {
            let tenant = arr(&doc["upstreams"])
                .chain(arr(&doc["routes"]))
                .find_map(|x| x["tenant"].as_str())
                .unwrap_or_default()
                .to_owned();
            [
                String::new(),
                tenant,
                String::new(),
                "round_robin".into(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ]
        }
    };
    Some(UPSTREAM_FIELDS.iter().copied().zip(values).collect())
}

/// Where upstream `id` is used: routes forwarding or mirroring to it, tcp
/// routes, other upstreams falling back to it, and any other section that
/// names it as its `upstream`.
pub fn upstream_users(doc: &Value, id: &str) -> Vec<String> {
    let mut out = Vec::new();
    for r in arr(&doc["routes"]) {
        let rid = sanitize(r["id"].as_str().unwrap_or("?"));
        if r["action"]["upstream"] == id {
            out.push(format!("route {rid}"));
        }
        if r["mirror"]["upstream"] == id {
            out.push(format!("route {rid} (mirror)"));
        }
        if r["middlewares"]["forward_auth"]["upstream"] == id {
            out.push(format!("route {rid} (forward_auth)"));
        }
    }
    for r in arr(&doc["tcp_routes"]) {
        if r["upstream"] == id {
            out.push(format!(
                "tcp route {}",
                sanitize(r["id"].as_str().unwrap_or("?"))
            ));
        }
    }
    for u in arr(&doc["upstreams"]) {
        if u["fallback"] == id && u["id"] != id {
            out.push(format!(
                "upstream {} (fallback)",
                sanitize(u["id"].as_str().unwrap_or("?"))
            ));
        }
    }
    // Sections beyond routes (API and AI gateways) that name it.
    fn walk(path: &str, v: &Value, id: &str, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    if (k == "upstream" || k == "fallback") && x == id {
                        out.push(format!("{path}.{k}"));
                    } else {
                        walk(&format!("{path}.{k}"), x, id, out);
                    }
                }
            }
            Value::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    walk(&format!("{path}[{i}]"), x, id, out);
                }
            }
            _ => {}
        }
    }
    for (k, v) in doc.as_object().into_iter().flatten() {
        if !matches!(k.as_str(), "routes" | "tcp_routes" | "upstreams") {
            walk(&sanitize(k), v, id, &mut out);
        }
    }
    out
}

fn pair(x: &str, what: &str) -> Result<(u64, u64), String> {
    let (a, b) = x
        .split_once('/')
        .ok_or_else(|| format!("{what}: two numbers such as 5/30"))?;
    Ok((number(a, what)?, number(b, what)?))
}

/// The document with upstream `original` changed to the form's values, or
/// with a new one. Timeouts, protocol, fallback and limits are kept; a
/// rename of an upstream in use is refused.
pub fn with_upstream(
    doc: &Value,
    original: Option<&str>,
    fields: &Fields,
) -> Result<Value, String> {
    let id = get(fields, 0);
    if id.is_empty() {
        return Err("the upstream needs an ID".into());
    }
    if let Some(o) = original
        && o != id
    {
        let users = upstream_users(doc, o);
        if !users.is_empty() {
            return Err(format!(
                "{} uses upstream {}; rename refused (change those first)",
                users.join(", "),
                sanitize(o)
            ));
        }
    }
    let mut doc = doc.clone();
    if !doc.is_object() {
        return Err("no configuration to change; apply one first".into());
    }
    if doc.get("upstreams").is_none() {
        doc["upstreams"] = json!([]);
    }
    let list = doc["upstreams"]
        .as_array_mut()
        .ok_or("the configuration's upstreams are not a list")?;
    if list.iter().any(|u| u["id"] == id && Some(id) != original) {
        return Err(format!("an upstream {} exists already", sanitize(id)));
    }
    let pos = match original {
        Some(o) => Some(list.iter().position(|u| u["id"] == o).ok_or_else(|| {
            format!(
                "upstream {} is no longer in the configuration; refresh",
                sanitize(o)
            )
        })?),
        None => None,
    };
    let mut u = pos.map_or_else(|| json!({}), |i| list[i].clone());
    u["id"] = json!(id);
    u["tenant"] = json!(get(fields, 1));
    let mut targets = Vec::new();
    for t in csv_list(get(fields, 2)) {
        let mut parts = t.split_whitespace();
        let address = parts.next().unwrap_or_default();
        let mut target = json!({"address": address});
        if let Some(w) = parts.next() {
            target["weight"] = json!(number::<u32>(w, "a target weight")?);
        }
        if parts.next().is_some() {
            return Err(format!(
                "target {}: an address and an optional weight",
                sanitize(&t)
            ));
        }
        targets.push(target);
    }
    if targets.is_empty() {
        return Err("give at least one target, such as 10.0.0.5:8080".into());
    }
    u["targets"] = Value::Array(targets);
    match get(fields, 3).to_ascii_lowercase().as_str() {
        "" | "round_robin" if u.get("balancing").is_none() => {}
        b if BALANCING.contains(&b) => u["balancing"] = json!(b),
        "" => remove_key(&mut u, "balancing"),
        other => {
            return Err(format!(
                "load balancing {}: {}",
                sanitize(other),
                BALANCING.join(", ")
            ));
        }
    }
    let by = get(fields, 9);
    match by.split_once(char::is_whitespace) {
        _ if matches!(by, "" | "client") => remove_key(&mut u, "hash_by"),
        None if matches!(by, "path" | "uri") => u["hash_by"] = json!(by),
        Some((kind @ ("header" | "cookie" | "query"), name)) => {
            u["hash_by"] = json!({kind: name.trim()});
        }
        _ => {
            return Err(format!(
                "consistent_hash by {}: client, path, uri, header NAME, cookie NAME or query NAME",
                sanitize(by)
            ));
        }
    }
    let path = get(fields, 4);
    if path.is_empty() {
        remove_key(&mut u, "health_check");
    } else {
        if !u.get("health_check").is_some_and(Value::is_object) {
            u["health_check"] = json!({});
        }
        let hc = &mut u["health_check"];
        hc["path"] = json!(path);
        for (i, k) in [(5, "interval_ms"), (6, "timeout_ms")] {
            match get(fields, i) {
                "" => remove_key(hc, k),
                x => hc[k] = json!(number::<u64>(x, k)?),
            }
        }
        match get(fields, 7) {
            "" => {
                remove_key(hc, "healthy_threshold");
                remove_key(hc, "unhealthy_threshold");
            }
            x => {
                let (h, un) = pair(x, "health thresholds")?;
                hc["healthy_threshold"] = json!(h);
                hc["unhealthy_threshold"] = json!(un);
            }
        }
        match get(fields, 10) {
            "" => remove_key(hc, "expect_status"),
            s => hc["expect_status"] = s.parse::<u16>().map_or_else(|_| json!(s), |n| json!(n)),
        }
        match get(fields, 11) {
            "" => remove_key(hc, "expect_body"),
            text => hc["expect_body"] = json!(text),
        }
    }
    match get(fields, 8).to_ascii_lowercase().as_str() {
        "" | "off" => remove_key(&mut u, "passive_health"),
        "on" => u["passive_health"] = json!({}),
        x => {
            let (f, s) = pair(x, "passive health")?;
            u["passive_health"] = json!({"max_failures": f, "ejection_seconds": s});
        }
    }
    match pos {
        Some(i) => list[i] = u,
        None => list.push(u),
    }
    Ok(doc)
}

/// The document without upstream `id`; refused while anything uses it.
pub fn without_upstream(doc: &Value, id: &str) -> Result<Value, String> {
    let users = upstream_users(doc, id);
    if !users.is_empty() {
        return Err(format!(
            "upstream {} is in use by {}; change those first",
            sanitize(id),
            users.join(", ")
        ));
    }
    let mut doc = doc.clone();
    let list = doc["upstreams"]
        .as_array_mut()
        .ok_or("the configuration has no upstreams")?;
    let before = list.len();
    list.retain(|u| u["id"] != id);
    if list.len() == before {
        return Err(format!(
            "upstream {} is no longer in the configuration; refresh",
            sanitize(id)
        ));
    }
    Ok(doc)
}

/// Fields of a canary step.
pub const ROLLOUT_FIELDS: [&str; 3] = [
    "Step: set, promote or abort",
    "Canary share, 0-100 % (set)",
    "Canary targets (comma-separated addresses; new ones are added)",
];

/// The `POST /rollouts/plan` request, as `ployrix-gateway-admin rollout`
/// sends it: promote is 100 %, abort 0 %.
pub fn rollout_request(upstream: &str, fields: &Fields) -> Result<(Value, String), String> {
    let step = get(fields, 0).to_ascii_lowercase();
    let percent: u8 = match step.as_str() {
        "promote" => 100,
        "abort" => 0,
        "set" | "" => get(fields, 1)
            .trim_end_matches('%')
            .trim()
            .parse::<u8>()
            .ok()
            .filter(|p| *p <= 100)
            .ok_or("give the canary's share, 0 to 100")?,
        other => return Err(format!("step {}: set, promote or abort", sanitize(other))),
    };
    let canary = csv_list(get(fields, 2));
    if canary.is_empty() {
        return Err("name the canary targets (their addresses)".into());
    }
    let step = if step.is_empty() { "set".into() } else { step };
    Ok((
        json!({"upstream": upstream, "canary": canary, "percent": percent}),
        step,
    ))
}

// ---------------------------------------------------------------------------
// Middleware builder.

/// A middleware the builder has a form for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MwKind {
    RateLimit,
    ResponseHeaders,
    RequestHeaders,
    Redirect,
    BasicAuth,
    IpAllowlist,
    IpDenylist,
    Compress,
    Cache,
    Waf,
}

impl MwKind {
    pub const ALL: [MwKind; 10] = [
        MwKind::RateLimit,
        MwKind::ResponseHeaders,
        MwKind::RequestHeaders,
        MwKind::Redirect,
        MwKind::BasicAuth,
        MwKind::IpAllowlist,
        MwKind::IpDenylist,
        MwKind::Compress,
        MwKind::Cache,
        MwKind::Waf,
    ];

    pub fn name(self) -> &'static str {
        match self {
            MwKind::RateLimit => "rate_limit",
            MwKind::ResponseHeaders => "response_headers",
            MwKind::RequestHeaders => "request_headers",
            MwKind::Redirect => "redirect",
            MwKind::BasicAuth => "basic_auth",
            MwKind::IpAllowlist => "ip_allowlist",
            MwKind::IpDenylist => "ip_denylist",
            MwKind::Compress => "compress",
            MwKind::Cache => "cache",
            MwKind::Waf => "waf",
        }
    }

    pub fn parse(x: &str) -> Result<Self, String> {
        let x = x.trim().to_ascii_lowercase();
        Self::ALL
            .into_iter()
            .find(|k| k.name() == x)
            .ok_or_else(|| {
                format!(
                    "middleware {}: {} (others: the advanced editor, E)",
                    sanitize(&x),
                    Self::ALL.map(MwKind::name).join(", ")
                )
            })
    }

    /// The form's labels for this kind; `compress` has none (on or off).
    pub fn fields(self) -> &'static [&'static str] {
        match self {
            MwKind::RateLimit => &[
                "Average requests per period",
                "Burst",
                "Period seconds (empty: 1)",
            ],
            MwKind::ResponseHeaders => &["Response headers: Name: value | Name: value"],
            MwKind::RequestHeaders => {
                &["Request headers: Name: value | … (a value of (kept) keeps the current one)"]
            }
            MwKind::Redirect => &[
                "Redirect to origin: https://host[:port], no path",
                "Status: 301, 302, 307 or 308",
            ],
            MwKind::BasicAuth => &[
                "Username (added, or its password replaced)",
                "Password (8-72 characters; hashed by the API, never shown)",
            ],
            MwKind::IpAllowlist => &["Allowed addresses or CIDR ranges (comma-separated)"],
            MwKind::IpDenylist => &["Refused addresses or CIDR ranges (comma-separated)"],
            MwKind::Compress => &[],
            MwKind::Cache => &[
                "Preset: none, wordpress or woocommerce",
                "Default TTL seconds (for responses that state none)",
                "Max TTL seconds (empty: the gateway's default)",
            ],
            MwKind::Waf => &["WAF mode: off, detect or block"],
        }
    }

    /// Choices per field.
    pub fn choices(self) -> Vec<Vec<String>> {
        let c = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        match self {
            MwKind::Redirect => vec![Vec::new(), c(&["301", "302", "307", "308"])],
            MwKind::Cache => vec![
                c(&["none", "wordpress", "woocommerce"]),
                Vec::new(),
                Vec::new(),
            ],
            MwKind::Waf => vec![c(&["off", "detect", "block"])],
            k => vec![Vec::new(); k.fields().len()],
        }
    }
}

/// Fields of the middleware builder's first step.
pub const MW_PICK_FIELDS: [&str; 2] = [
    "Middleware: rate_limit, response_headers, request_headers, redirect, basic_auth, ip_allowlist, ip_denylist, compress, cache or waf",
    "Remove it: yes or no",
];

/// The marker a request header value shows instead of its value.
pub const KEPT: &str = "(kept)";

fn route_mut<'a>(doc: &'a mut Value, id: &str) -> Result<&'a mut Value, String> {
    doc["routes"]
        .as_array_mut()
        .and_then(|l| l.iter_mut().find(|r| r["id"] == id))
        .ok_or_else(|| "that route is no longer in the configuration; refresh".to_owned())
}

fn route_ref<'a>(doc: &'a Value, id: &str) -> Result<&'a Value, String> {
    arr(&doc["routes"])
        .find(|r| r["id"] == id)
        .ok_or_else(|| "that route is no longer in the configuration; refresh".to_owned())
}

/// The builder's form values for `kind` on route `id`, from what it has.
/// Request header values are never shown: they may carry credentials.
pub fn middleware_values(doc: &Value, id: &str, kind: MwKind) -> Result<Vec<String>, String> {
    let r = route_ref(doc, id)?;
    let m = &r["middlewares"];
    let n = |v: &Value| v.as_u64().map(|x| x.to_string()).unwrap_or_default();
    Ok(match kind {
        MwKind::RateLimit => {
            let rl = &m["rate_limit"];
            vec![n(&rl["average"]), n(&rl["burst"]), n(&rl["period_seconds"])]
        }
        MwKind::ResponseHeaders => vec![headers_text(&m["response_headers"])],
        MwKind::RequestHeaders => vec![
            m["request_headers"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(k, _)| format!("{k}: {KEPT}"))
                .collect::<Vec<_>>()
                .join(" | "),
        ],
        MwKind::Redirect => {
            let rd = &m["redirect"];
            let status = match (rd["status"].as_u64(), rd["permanent"].as_bool()) {
                (Some(s), _) => s.to_string(),
                (None, Some(true)) => "301".into(),
                (None, _) if rd.is_object() => "302".into(),
                _ => "308".into(),
            };
            vec![rd["to"].as_str().unwrap_or_default().to_owned(), status]
        }
        MwKind::BasicAuth => vec![String::new(), String::new()],
        MwKind::IpAllowlist | MwKind::IpDenylist => vec![
            arr(&m[kind.name()])
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", "),
        ],
        MwKind::Compress => Vec::new(),
        MwKind::Cache => {
            let c = &m["cache"];
            vec![
                c["preset"].as_str().unwrap_or("none").to_owned(),
                n(&c["default_ttl_seconds"]),
                n(&c["max_ttl_seconds"]),
            ]
        }
        MwKind::Waf => vec![r["waf"]["mode"].as_str().unwrap_or("off").to_owned()],
    })
}

/// The document with middleware `kind` of route `id` set from the form.
/// Basic auth takes the bcrypt hash the API made (`hash`), never a
/// password. What the form does not show is kept.
pub fn with_middleware(
    doc: &Value,
    id: &str,
    kind: MwKind,
    fields: &Fields,
    hash: Option<&str>,
) -> Result<Value, String> {
    let mut new = doc.clone();
    let route = route_mut(&mut new, id)?;
    if route["action"]["type"] == "redirect_https" && kind != MwKind::Waf {
        return Err("a redirect_https route runs no middleware".into());
    }
    match kind {
        MwKind::RateLimit => {
            let avg: u32 = number(get(fields, 0), "the average")?;
            let burst: u32 = number(get(fields, 1), "the burst")?;
            let m = middlewares_mut(route);
            let mut rl = m
                .get("rate_limit")
                .filter(|r| r.is_object())
                .cloned()
                .unwrap_or_else(|| json!({}));
            rl["average"] = json!(avg);
            rl["burst"] = json!(burst);
            match get(fields, 2) {
                "" => remove_key(&mut rl, "period_seconds"),
                p => rl["period_seconds"] = json!(number::<u32>(p, "the period")?),
            }
            m.insert("rate_limit".into(), rl);
        }
        MwKind::ResponseHeaders => {
            let h = parse_headers(get(fields, 0))?;
            if h.is_empty() {
                remove_middleware(route, "response_headers");
            } else {
                middlewares_mut(route).insert("response_headers".into(), Value::Object(h));
            }
        }
        MwKind::RequestHeaders => {
            let old = route["middlewares"]["request_headers"].clone();
            let mut h = parse_headers(get(fields, 0))?;
            for (k, v) in &mut h {
                if v == KEPT {
                    *v = old
                        .get(k)
                        .cloned()
                        .ok_or_else(|| format!("{} has no value to keep; type one", sanitize(k)))?;
                }
            }
            if h.is_empty() {
                remove_middleware(route, "request_headers");
            } else {
                middlewares_mut(route).insert("request_headers".into(), Value::Object(h));
            }
        }
        MwKind::Redirect => {
            let to = get(fields, 0);
            if !(to.starts_with("https://") || to.starts_with("http://")) {
                return Err("redirect to an origin such as https://www.example.com".into());
            }
            let status: u16 = match get(fields, 1) {
                "" => 308,
                s => number(s, "the status")?,
            };
            middlewares_mut(route).insert(
                "redirect".into(),
                json!({"to": to, "permanent": matches!(status, 301 | 308), "status": status}),
            );
        }
        MwKind::BasicAuth => {
            let user = get(fields, 0);
            if user.is_empty() || user.contains(':') {
                return Err("give a username without ':'".into());
            }
            let hash = hash.ok_or("the password was not hashed")?;
            let m = middlewares_mut(route);
            let mut users: Vec<Value> = m
                .get("basic_auth")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let entry = json!({"username": user, "hash": hash});
            match users.iter_mut().find(|u| u["username"] == user) {
                Some(u) => *u = entry,
                None => users.push(entry),
            }
            m.insert("basic_auth".into(), Value::Array(users));
        }
        MwKind::IpAllowlist | MwKind::IpDenylist => {
            let list = csv_list(get(fields, 0));
            if list.is_empty() {
                remove_middleware(route, kind.name());
            } else {
                middlewares_mut(route).insert(kind.name().into(), json!(list));
            }
        }
        MwKind::Compress => {
            middlewares_mut(route).insert("compress".into(), json!(true));
        }
        MwKind::Cache => {
            let m = middlewares_mut(route);
            let mut c = m
                .get("cache")
                .filter(|c| c.is_object())
                .cloned()
                .unwrap_or_else(|| json!({}));
            match get(fields, 0).to_ascii_lowercase().as_str() {
                "" | "none" => remove_key(&mut c, "preset"),
                p @ ("wordpress" | "woocommerce") => c["preset"] = json!(p),
                other => {
                    return Err(format!(
                        "cache preset {}: none, wordpress or woocommerce",
                        sanitize(other)
                    ));
                }
            }
            match get(fields, 1) {
                "" => remove_key(&mut c, "default_ttl_seconds"),
                x => c["default_ttl_seconds"] = json!(number::<u32>(x, "the default TTL")?),
            }
            match get(fields, 2) {
                "" => remove_key(&mut c, "max_ttl_seconds"),
                x => c["max_ttl_seconds"] = json!(number::<u32>(x, "the max TTL")?),
            }
            m.insert("cache".into(), c);
        }
        MwKind::Waf => match get(fields, 0).to_ascii_lowercase().as_str() {
            "" | "off" => {
                if route.get("waf").is_some_and(Value::is_object) {
                    route["waf"]["mode"] = json!("off");
                }
            }
            mode @ ("detect" | "block") => {
                if !route.get("waf").is_some_and(Value::is_object) {
                    route["waf"] = json!({});
                }
                route["waf"]["mode"] = json!(mode);
            }
            other => return Err(format!("WAF {}: off, detect or block", sanitize(other))),
        },
    }
    Ok(new)
}

/// The document without middleware `kind` on route `id` (also its place
/// in `order` and `disabled`).
pub fn without_middleware(doc: &Value, id: &str, kind: MwKind) -> Result<Value, String> {
    let mut new = doc.clone();
    let route = route_mut(&mut new, id)?;
    if kind == MwKind::Waf {
        if route.get("waf").is_none() {
            return Err("this route has no WAF policy".into());
        }
        remove_key(route, "waf");
        return Ok(new);
    }
    let name = kind.name();
    if route["middlewares"].get(name).is_none() {
        return Err(format!("this route has no {name}"));
    }
    if let Some(m) = route.get_mut("middlewares").and_then(Value::as_object_mut) {
        for list in ["order", "disabled"] {
            if let Some(a) = m.get_mut(list).and_then(Value::as_array_mut) {
                a.retain(|x| x != name);
                if a.is_empty() {
                    m.remove(list);
                }
            }
        }
    }
    remove_middleware(route, name);
    Ok(new)
}

// ---------------------------------------------------------------------------
// Advanced editor, export and import.

/// What the advanced editor opens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    Whole,
    Route(String),
    Upstream(String),
    /// The middlewares object of a route.
    Middlewares(String),
}

impl Scope {
    pub fn describe(&self) -> String {
        match self {
            Scope::Whole => "the configuration".into(),
            Scope::Route(r) => format!("route {}", sanitize(r)),
            Scope::Upstream(u) => format!("upstream {}", sanitize(u)),
            Scope::Middlewares(r) => format!("the middlewares of route {}", sanitize(r)),
        }
    }
}

fn find_in<'a>(doc: &'a Value, list: &str, id: &str) -> Result<&'a Value, String> {
    arr(&doc[list]).find(|x| x["id"] == id).ok_or_else(|| {
        format!(
            "{} is no longer in the configuration; refresh",
            sanitize(id)
        )
    })
}

/// The part of the document the scope names.
pub fn scope_value(doc: &Value, scope: &Scope) -> Result<Value, String> {
    Ok(match scope {
        Scope::Whole => doc.clone(),
        Scope::Route(id) => find_in(doc, "routes", id)?.clone(),
        Scope::Upstream(id) => find_in(doc, "upstreams", id)?.clone(),
        Scope::Middlewares(id) => {
            let r = find_in(doc, "routes", id)?;
            match r.get("middlewares") {
                Some(m) => m.clone(),
                None => json!({}),
            }
        }
    })
}

/// The document with the scope's part replaced by `edited`. A renamed
/// route or upstream may not take another one's id.
pub fn with_scope_value(doc: &Value, scope: &Scope, edited: Value) -> Result<Value, String> {
    let (list, id) = match scope {
        Scope::Whole if edited.is_object() => return Ok(edited),
        Scope::Whole => return Err("the configuration is a JSON object".into()),
        Scope::Route(id) | Scope::Middlewares(id) => ("routes", id),
        Scope::Upstream(id) => ("upstreams", id),
    };
    if !edited.is_object() {
        return Err("the edited part is a JSON object".into());
    }
    let mut new = doc.clone();
    if let Scope::Route(_) | Scope::Upstream(_) = scope {
        let new_id = edited["id"]
            .as_str()
            .ok_or("the edited part needs its id")?;
        if new_id != id && arr(&doc[list]).any(|x| x["id"] == new_id) {
            return Err(format!("{} is taken by another one", sanitize(new_id)));
        }
    }
    let item = new[list]
        .as_array_mut()
        .and_then(|l| l.iter_mut().find(|x| x["id"] == id.as_str()))
        .ok_or_else(|| {
            format!(
                "{} is no longer in the configuration; refresh",
                sanitize(id)
            )
        })?;
    match scope {
        Scope::Middlewares(_) => {
            if edited.as_object().is_some_and(Map::is_empty) {
                remove_key(item, "middlewares");
            } else {
                item["middlewares"] = edited;
            }
        }
        _ => *item = edited,
    }
    Ok(new)
}

/// What stands in a file for a value the API redacts for readers.
pub const REDACTED: &str = "(redacted)";

/// A copy safe to write to a file or an editor: basic-auth hashes and
/// request header values (upstream credentials) replaced, as the API does
/// for readers without `config_write` (`admin::guard::redact`).
pub fn redacted(v: &Value) -> Value {
    let mut v = v.clone();
    ployrix_gateway_admin::guard::redact(&mut v);
    v
}

/// `edited` with every redacted value put back from `original` at the
/// same place. Only the places the API redacts are restored (a `hash`, and
/// the values of `request_headers`, matched by header name); `(redacted)`
/// anywhere else is kept as typed. List items are matched by `id`, else
/// `username`, else `name`, never by position. A redacted value with
/// nothing to take back from (a new user or header) is refused: type the
/// real value. So is a kept request header on a route whose target changed
/// (another action or upstream, or an upstream with other targets): the
/// credential would go somewhere new, so it must be typed again.
pub fn restore_redacted(edited: &Value, original: &Value) -> Result<Value, String> {
    struct Ctx<'a> {
        /// Upstreams whose targets differ from the original's.
        moved: &'a std::collections::BTreeSet<String>,
    }
    fn identity(v: &Value) -> Option<(&'static str, &Value)> {
        ["id", "username", "name"]
            .into_iter()
            .find_map(|k| v.get(k).filter(|x| x.is_string()).map(|x| (k, x)))
    }
    #[allow(clippy::too_many_arguments)]
    fn go(
        e: &mut Value,
        o: Option<&Value>,
        path: &str,
        key: Option<&str>,
        parent: Option<&str>,
        retargeted: Option<&str>,
        cx: &Ctx<'_>,
    ) -> Result<(), String> {
        match e {
            Value::String(s) if s == REDACTED => {
                let header = parent == Some("request_headers");
                if key != Some("hash") && !header {
                    // Not a place the API redacts: a value as typed.
                    return Ok(());
                }
                if header && let Some(route) = retargeted {
                    return Err(format!(
                        "{path} is {REDACTED} but route {route} now sends requests to another target; type the header value again (the kept credential would go there)"
                    ));
                }
                match o {
                    Some(Value::String(x)) => {
                        *s = x.clone();
                        Ok(())
                    }
                    _ => Err(format!(
                        "{path} is {REDACTED} but has no current value to keep; type the value"
                    )),
                }
            }
            Value::Object(m) => {
                // A route: does it still send where it did?
                let mut here = retargeted.map(str::to_owned);
                if let Some(action) = m.get("action") {
                    let upstream = action.get("upstream").and_then(Value::as_str);
                    let changed = o.is_some_and(|o| o.get("action") != Some(action))
                        || upstream.is_some_and(|u| cx.moved.contains(u));
                    if changed {
                        here = Some(
                            m.get("id")
                                .and_then(Value::as_str)
                                .map_or_else(|| path.to_owned(), sanitize),
                        );
                    }
                }
                for (k, v) in m.iter_mut() {
                    go(
                        v,
                        o.and_then(|o| o.get(k)),
                        &format!("{path}/{k}"),
                        Some(k),
                        key,
                        here.as_deref(),
                        cx,
                    )?;
                }
                Ok(())
            }
            Value::Array(a) => {
                for (i, v) in a.iter_mut().enumerate() {
                    let from = identity(v).and_then(|(k, id)| {
                        o.and_then(Value::as_array)
                            .and_then(|l| l.iter().find(|x| x.get(k) == Some(id)))
                    });
                    go(v, from, &format!("{path}/{i}"), None, key, retargeted, cx)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    // Upstreams (in a whole document) whose targets or TLS changed.
    let mut moved = std::collections::BTreeSet::new();
    if let (Some(new), Some(old)) = (
        edited.get("upstreams").and_then(Value::as_array),
        original.get("upstreams").and_then(Value::as_array),
    ) {
        for u in new {
            let Some(id) = u.get("id").and_then(Value::as_str) else {
                continue;
            };
            let before = old.iter().find(|x| x.get("id") == u.get("id"));
            let same = before.is_some_and(|b| {
                b.get("targets") == u.get("targets") && b.get("tls") == u.get("tls")
            });
            if !same {
                moved.insert(id.to_owned());
            }
        }
    }
    let mut out = edited.clone();
    go(
        &mut out,
        Some(original),
        "",
        None,
        None,
        None,
        &Ctx { moved: &moved },
    )?;
    Ok(out)
}

/// Largest configuration file imported (the panel takes 16 MiB documents;
/// a hand-kept file is far smaller).
pub const MAX_CONFIG_FILE: u64 = 4 << 20;

/// Fields of the export form.
pub const EXPORT_FIELDS: [&str; 1] = ["File to write (absolute path; it must not exist yet)"];
/// Fields of the import form.
pub const IMPORT_CONFIG_FIELDS: [&str; 1] = ["Configuration file to import (absolute path, JSON)"];

/// An absolute path from a field.
pub fn absolute(x: &str, what: &str) -> Result<PathBuf, String> {
    let p = PathBuf::from(x.trim());
    if x.trim().is_empty() || !p.is_absolute() {
        return Err(format!("{what}: give an absolute path"));
    }
    Ok(p)
}

/// Reads a regular file (not a link, device or pipe) of at most `max`
/// bytes.
pub fn read_regular(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let shown = sanitize(&path.display().to_string());
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("{shown}: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("{shown} is not a regular file"));
    }
    let f = std::fs::File::open(path).map_err(|e| format!("{shown}: {e}"))?;
    let meta = f.metadata().map_err(|e| format!("{shown}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{shown} is not a regular file"));
    }
    if meta.len() > max {
        return Err(format!("{shown} is larger than {} KiB", max >> 10));
    }
    let mut out = Vec::with_capacity(meta.len() as usize);
    f.take(max + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("{shown}: {e}"))?;
    if out.len() as u64 > max {
        return Err(format!("{shown} is larger than {} KiB", max >> 10));
    }
    Ok(out)
}

/// Writes `bytes` to a new file, owner-only (0600); an existing file is
/// never overwritten.
pub fn write_new_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    let shown = sanitize(&path.display().to_string());
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600);
    }
    let mut f = o.open(path).map_err(|e| format!("{shown}: {e}"))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{shown}: {e}"))
}

/// An imported (or edited) configuration file as JSON, its redacted values
/// taken from the running document.
pub fn parse_config_text(text: &[u8], running: &Value) -> Result<Value, String> {
    let v: Value = serde_json::from_slice(text).map_err(|e| format!("not JSON: {e}"))?;
    // An export of `GET /config` (with its version) is accepted as well.
    let v = match (v.get("document"), v.get("version")) {
        (Some(d), Some(_)) if d.is_object() => d.clone(),
        _ => v,
    };
    if !v.is_object() {
        return Err("the configuration is a JSON object".into());
    }
    restore_redacted(&v, running)
}

// ---------------------------------------------------------------------------
// Migration assistant.

/// Fields of the migration form.
pub const MIGRATE_FIELDS: [&str; 3] = [
    "Source: nginx, traefik or caddy",
    "Configuration file (absolute path, at most 256 KiB)",
    "Tenant (empty: the first upstream's)",
];

/// What the migration form asks the worker to read and send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrateInput {
    pub source: String,
    pub file: PathBuf,
    pub tenant: Option<String>,
}

pub fn migrate_input(fields: &Fields) -> Result<MigrateInput, String> {
    let source = get(fields, 0).to_ascii_lowercase();
    if !matches!(source.as_str(), "nginx" | "traefik" | "caddy") {
        return Err("the source is nginx, traefik or caddy".into());
    }
    Ok(MigrateInput {
        source,
        file: absolute(get(fields, 1), "the configuration file")?,
        tenant: Some(get(fields, 2).to_owned()).filter(|t| !t.is_empty()),
    })
}

/// The migration report as preview lines: counts, then each item to review
/// (where and why); items the gateway's defaults cover are counted only.
pub fn report_lines(r: &Value) -> Vec<String> {
    if !r.is_object() {
        return Vec::new();
    }
    let list: Vec<&Value> = arr(&r["not_converted"]).collect();
    let (review, defaults): (Vec<&Value>, Vec<&Value>) =
        list.into_iter().partition(|s| s["harmless"] != true);
    let n = |v: &Value| v.as_u64().map_or("-".into(), |x| x.to_string());
    let mut out = vec![format!(
        "{} route(s) and {} upstream(s) converted; {} item(s) to review, {} covered by the gateway's defaults",
        n(&r["routes"]),
        n(&r["upstreams"]),
        review.len(),
        defaults.len()
    )];
    for s in review.iter().take(100) {
        out.push(format!(
            "! not converted: {} — {} ({})",
            sanitize(s["what"].as_str().unwrap_or_default()),
            sanitize(s["reason"].as_str().unwrap_or_default()),
            sanitize(s["at"].as_str().unwrap_or_default())
        ));
    }
    if review.len() > 100 {
        out.push(format!("… and {} more to review", review.len() - 100));
    }
    out
}

// ---------------------------------------------------------------------------
// Static sites.

/// Fields of the site forms.
pub const SITE_FIELDS: [&str; 1] = ["Site name (lower-case letters, digits, '-')"];
pub const UPLOAD_FIELDS: [&str; 2] = [
    "Site",
    "Archive on this machine (absolute path: .tar.gz, .tgz, .tar or .zip)",
];

/// The archive an upload sends, checked before anything is asked: an
/// absolute path to a regular file (not a link) with a known extension,
/// not empty and within the panel's limit. Answers its size.
pub fn archive_check(path: &Path) -> Result<u64, String> {
    let shown = sanitize(&path.display().to_string());
    if !path.is_absolute() {
        return Err("the archive needs an absolute path".into());
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if ![".tar.gz", ".tgz", ".tar", ".zip"]
        .iter()
        .any(|e| name.ends_with(e))
    {
        return Err(format!("{shown}: a .tar.gz, .tgz, .tar or .zip archive"));
    }
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("{shown}: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("{shown} is not a regular file"));
    }
    let max = ployrix_gateway_admin::sites::MAX_ARCHIVE;
    match meta.len() {
        0 => Err(format!("{shown} is empty")),
        n if n > max => Err(format!(
            "{shown} is {} MiB; the limit is {} MiB",
            n >> 20,
            max >> 20
        )),
        n => Ok(n),
    }
}

/// Bytes as a short size.
pub fn size_text(n: u64) -> String {
    match n {
        n if n >= 1 << 20 => format!("{:.1} MiB", n as f64 / f64::from(1u32 << 20)),
        n if n >= 1 << 10 => format!("{:.1} KiB", n as f64 / 1024.0),
        n => format!("{n} bytes"),
    }
}

/// One sentence from an upload's answer.
pub fn upload_summary(site: &str, v: &Value) -> String {
    format!(
        "release {} of {}: {} file(s), {} bytes{}; s serves it on a route",
        sanitize(v["id"].as_str().unwrap_or_default()),
        sanitize(site),
        v["files"].as_u64().unwrap_or(0),
        v["bytes"].as_u64().unwrap_or(0),
        match v["skipped"].as_u64() {
            Some(n) if n > 0 => format!(", {n} hidden entries left out"),
            _ => String::new(),
        }
    )
}

// ---------------------------------------------------------------------------
// Remote nodes.

/// Fields of the invite form.
pub const INVITE_FIELDS: [&str; 2] = [
    "Node name (lower-case letters, digits and '-')",
    "Node admin address (host:port on a private network)",
];

pub fn invite_request(fields: &Fields) -> Result<Value, String> {
    let (name, address) = (get(fields, 0), get(fields, 1));
    if name.is_empty() || address.is_empty() {
        return Err("give the node's name and admin address".into());
    }
    Ok(json!({"name": name, "address": address}))
}

/// The invite's answer as the lines shown once: the code, then the
/// command the node runs (the code is never an argument there).
pub fn invite_view(answer: &Value, panel_url: &str) -> Vec<String> {
    vec![
        format!(
            "Invite for node {}, single use, valid until {} (unix time):",
            sanitize(answer["name"].as_str().unwrap_or_default()),
            answer["expires_at"]
        ),
        String::new(),
        format!(
            "  {}",
            sanitize(answer["code"].as_str().unwrap_or_default())
        ),
        String::new(),
        "On the node run:".into(),
        format!(
            "  ployrix-gateway-admin node enroll --panel {}/",
            sanitize(panel_url.trim_end_matches('/'))
        ),
        "and paste the code when it asks for it.".into(),
        String::new(),
        "The code is shown only here: closing this view forgets it.".into(),
    ]
}

/// The `$VISUAL` / `$EDITOR` command split into words (no shell), or `vi`.
pub fn editor_command(visual: Option<&str>, editor: Option<&str>) -> Vec<String> {
    [visual, editor]
        .into_iter()
        .flatten()
        .map(|e| e.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
        .find(|w| !w.is_empty())
        .unwrap_or_else(|| vec!["vi".into()])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(labels: &[&'static str], values: &[&str]) -> Vec<(&'static str, String)> {
        labels
            .iter()
            .copied()
            .zip(values.iter().map(|v| (*v).to_owned()))
            .collect()
    }

    fn container() -> Value {
        json!({"name": "shop-web-1", "ports": [80, 9000],
               "networks": {"shop_default": "172.20.0.5", "v6": "fd00::5", "none": null}})
    }

    #[test]
    fn a_container_target_uses_the_chosen_network_or_its_name() {
        let c = container();
        assert_eq!(
            container_target(&c, "shop_default", "80").unwrap(),
            "172.20.0.5:80"
        );
        assert_eq!(
            container_target(&c, "v6", "9000").unwrap(),
            "[fd00::5]:9000"
        );
        assert_eq!(container_target(&c, "name", "80").unwrap(), "shop-web-1:80");
        assert_eq!(container_target(&c, "", "80").unwrap(), "shop-web-1:80");
        assert!(
            container_target(&c, "none", "80")
                .unwrap_err()
                .contains("no address")
        );
        assert!(
            container_target(&c, "other", "80")
                .unwrap_err()
                .contains("not on")
        );
        assert!(container_target(&c, "name", "0").is_err());
        assert!(container_target(&c, "name", "x").is_err());
        let odd = json!({"name": "bad name", "networks": {}});
        assert!(container_target(&odd, "name", "80").is_err());
        let ch = container_route_choices(&c);
        assert_eq!(ch[4], vec!["80", "9000"]);
        assert!(ch[5].contains(&"shop_default".to_owned()) && !ch[5].contains(&"none".to_owned()));
        assert_eq!(ch[5].last().unwrap(), "name");
    }

    #[test]
    fn routing_a_container_asks_the_domain_engine_with_a_new_target() {
        let c = container();
        let f = fields(
            &CONTAINER_ROUTE_FIELDS,
            &["shop.example", "www", "yes", "308", "80", "shop_default"],
        );
        let r = container_domain_request(&c, &f).unwrap();
        assert_eq!(
            r,
            json!({"domain": "shop.example", "canonical": "www", "https": true,
                   "redirect_status": 308, "target": "172.20.0.5:80"})
        );
        let f = fields(
            &CONTAINER_ROUTE_FIELDS,
            &["", "www", "yes", "308", "80", "name"],
        );
        assert!(container_domain_request(&c, &f).is_err());
        let doc = json!({"routes": [
            {"id": "r1", "hosts": ["www.shop.example"], "action": {"type": "forward", "upstream": "u"}},
            {"id": "r2", "hosts": ["shop.example"], "action": {"type": "redirect_https"}}]});
        assert_eq!(
            forward_route_for(&doc, "shop.example").as_deref(),
            Some("r1")
        );
        assert_eq!(forward_route_for(&doc, "other.example"), None);
    }

    #[test]
    fn the_label_request_follows_the_api_grammar() {
        let f = fields(
            &LABEL_FIELDS,
            &[
                "a.example, www.a.example",
                "8080",
                "/api",
                "yes",
                "acme",
                "web",
                "yes",
                "static",
            ],
        );
        assert_eq!(
            labels_request(&f).unwrap(),
            json!({"hosts": ["a.example", "www.a.example"], "port": 8080, "path": "/api",
                   "strip_path": true, "tls": "acme", "network": "web", "compress": true,
                   "cache": "static"})
        );
        let f = fields(&LABEL_FIELDS, &["a.example", "", "", "", "", "", "", ""]);
        assert_eq!(
            labels_request(&f).unwrap(),
            json!({"hosts": ["a.example"], "strip_path": false, "tls": "auto",
                   "compress": false, "cache": "none"})
        );
        assert!(labels_request(&fields(&LABEL_FIELDS, &[""; 8])).is_err());
        let f = fields(&LABEL_FIELDS, &["a.example", "", "", "", "tls", "", "", ""]);
        assert!(labels_request(&f).is_err());
        let view = labels_view(&json!({
            "labels": {"ployrix.gateway.enable": "true"},
            "compose": "labels:\n  - \"ployrix.gateway.enable=true\"",
            "docker_run": "--label 'ployrix.gateway.enable=true'\u{1b}[2J"}));
        assert!(view.contains(&"  ployrix.gateway.enable=true".to_owned()));
        assert!(view.iter().any(|l| l.contains("labels:")));
        assert!(view.iter().all(|l| !l.contains('\u{1b}')), "sanitized");
        let ch = label_choices(Some(&container()));
        assert_eq!(ch[1], vec!["80", "9000"]);
        assert!(label_choices(None)[1].is_empty());
    }

    #[test]
    fn browse_paths_keep_slashes_and_encode_the_rest() {
        assert_eq!(browse_path(0, ""), "/api/v1/browse?root=0&path=");
        assert_eq!(
            browse_path(1, "www/my site&x=1"),
            "/api/v1/browse?root=1&path=www/my%20site%26x%3D1"
        );
        assert_eq!(segment("a b/c"), "a%20b%2Fc");
    }

    #[test]
    fn the_route_form_builds_a_redirect_and_refuses_a_respond_redirect() {
        let doc = route_doc();
        let mut f = route_fields(&doc, "site");
        let mut r = doc["routes"][0].clone();
        assert_eq!(f[rf::TO].1, "");
        assert_eq!(f[rf::KEEP_QUERY].1, "no");
        f[rf::ACTION].1 = "redirect".into();
        assert!(apply_action(&mut r, &f, false).unwrap_err().contains("URL"));
        for (bad, why) in [
            ("ftp://x.example/", "https://"),
            ("https://user@x.example/", "user name"),
            ("https://x.example/a b", "spaces"),
            ("https://x.example\\@evil/", "backslash"),
        ] {
            f[rf::TO].1 = bad.into();
            let e = apply_action(&mut r, &f, false).unwrap_err();
            assert!(e.contains(why), "{bad}: {e}");
        }
        f[rf::TO].1 = "https://github.com/ployrix/gateway".into();
        apply_action(&mut r, &f, false).unwrap();
        assert_eq!(
            r["action"],
            json!({"type": "redirect", "to": "https://github.com/ployrix/gateway"}),
            "an empty status leaves the default (302)"
        );
        f[rf::STATUS].1 = "301".into();
        f[rf::KEEP_QUERY].1 = "yes".into();
        apply_action(&mut r, &f, false).unwrap();
        assert_eq!(
            r["action"],
            json!({"type": "redirect", "to": "https://github.com/ployrix/gateway", "status": 301, "keep_query": true})
        );
        // The form shows it again as it was.
        let mut edited = doc.clone();
        edited["routes"][0] = r.clone();
        let again = route_fields(&edited, "site");
        assert_eq!(again[rf::ACTION].1, "redirect");
        assert_eq!(again[rf::TO].1, "https://github.com/ployrix/gateway");
        assert_eq!(
            (
                again[rf::STATUS].1.as_str(),
                again[rf::KEEP_QUERY].1.as_str()
            ),
            ("301", "yes")
        );
        f[rf::STATUS].1 = "303".into();
        assert!(
            apply_action(&mut r, &f, false)
                .unwrap_err()
                .contains("301, 302, 307 or 308")
        );
        // respond: never a redirect status (it sends no Location).
        f[rf::ACTION].1 = "respond".into();
        for code in ["301", "302", "303", "307", "308"] {
            f[rf::STATUS].1 = code.into();
            let e = apply_action(&mut r, &f, false).unwrap_err();
            assert!(e.contains("redirect action"), "{code}: {e}");
        }
        f[rf::STATUS].1 = "410".into();
        apply_action(&mut r, &f, false).unwrap();
        assert_eq!(r["action"], json!({"type": "respond", "status": 410}));
        // The result is a document the gateway accepts.
        edited["routes"][0] = r;
        edited["routes"][0]["action"] =
            json!({"type": "redirect", "to": "https://x.example/", "status": 307});
        // Status choices follow the action.
        assert_eq!(status_choices("redirect")[0], "302");
        assert_eq!(status_choices("redirect_https")[0], "308");
        assert!(
            status_choices("respond")
                .iter()
                .all(|c| !c.starts_with('3'))
        );
        assert!(status_choices("forward").is_empty());
    }

    /// The domain engine of the panel, then the wizard's redirect.
    fn planned_redirect(doc: &Value, values: [&str; 8]) -> (Value, Vec<String>) {
        let fields: Vec<(&'static str, String)> = super::super::DOMAIN_FIELDS
            .iter()
            .copied()
            .zip(values.map(String::from))
            .collect();
        let (request, action, stand_in) = super::super::domain_redirect(&fields, doc)
            .unwrap()
            .expect("a redirect");
        let req: ployrix_gateway_admin::domains::Request =
            serde_json::from_value(request.clone()).expect("the engine reads the request");
        let plan = ployrix_gateway_admin::domains::plan(doc, &req).expect("plan");
        let notes: Vec<String> = plan.notes.clone();
        let (new, notes) =
            domain_as_redirect(&plan.document, &request, action, stand_in, &notes).unwrap();
        ployrix_gateway_config::GatewayConfig::from_json(new.to_string().as_bytes())
            .unwrap_or_else(|e| panic!("{e}\n{new:#}"));
        (new, notes)
    }

    fn domain_doc() -> Value {
        json!({
            "version": 1,
            "listeners": [
                {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
                {"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"}
            ],
            "acme": {"directory_url": "https://acme.test/dir", "agree_to_terms": true,
                     "storage_dir": "/var/lib/g/acme", "certificates": []},
            "upstreams": [{"id": "app", "tenant": "t", "targets": [{"address": "127.0.0.1:8080"}]}],
            "routes": [{"id": "other", "tenant": "t", "listeners": ["web"], "hosts": ["other.test"],
                        "action": {"type": "forward", "upstream": "app"}}]
        })
    }

    #[test]
    fn the_domain_wizard_redirects_every_name_of_a_domain_in_one_hop() {
        let doc = domain_doc();
        let (new, notes) = planned_redirect(
            &doc,
            [
                "old.example",
                "www",
                "yes",
                "301",
                "app",
                "",
                "https://new.example/welcome",
                "yes",
            ],
        );
        let routes: Vec<&Value> = arr(&new["routes"]).collect();
        let mine: Vec<&&Value> = routes
            .iter()
            .filter(|r| r["id"].as_str().unwrap().starts_with("domain-"))
            .collect();
        assert_eq!(
            mine.len(),
            1,
            "one route, no HTTP→HTTPS hop and no alias route: {new:#}"
        );
        let r = mine[0];
        assert_eq!(r["id"], "domain-www-old-example");
        assert_eq!(r["hosts"], json!(["www.old.example", "old.example"]));
        assert_eq!(r["listeners"], json!(["web", "websecure"]));
        assert_eq!(
            r["action"],
            json!({"type": "redirect", "to": "https://new.example/welcome", "status": 301, "keep_query": true})
        );
        assert_eq!(r["tenant"], "t");
        // The upstream that existed is untouched; the certificate covers both names.
        assert_eq!(new["upstreams"], doc["upstreams"]);
        let cert = &new["acme"]["certificates"][0];
        assert_eq!(cert["hosts"], json!(["www.old.example", "old.example"]));
        assert!(
            notes[0].contains("http(s)://www.old.example/… and http(s)://old.example/… → https://new.example/welcome (301"),
            "{notes:?}"
        );
        assert!(
            notes.iter().any(|n| n.starts_with("certificate")),
            "{notes:?}"
        );

        // Plain HTTP, one name, no upstream in the configuration: the
        // stand-in upstream the plan needed is gone again.
        let mut bare = domain_doc();
        bare["upstreams"] = json!([]);
        bare["listeners"] = json!([{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}]);
        bare.as_object_mut().unwrap().remove("acme");
        bare["routes"][0]["action"] = json!({"type": "respond", "status": 404});
        let (new, notes) = planned_redirect(
            &bare,
            [
                "go.example",
                "none",
                "no",
                "",
                "",
                "",
                "https://github.com/ployrix",
                "",
            ],
        );
        assert_eq!(new["upstreams"], json!([]), "{new:#}");
        let r = arr(&new["routes"])
            .find(|r| r["id"] == "domain-go-example")
            .expect("route");
        assert_eq!(r["hosts"], json!(["go.example"]));
        assert_eq!(r["listeners"], json!(["web"]));
        assert_eq!(r["action"]["status"], 308, "the wizard's status field");
        assert!(r["action"].get("keep_query").is_none());
        assert!(
            notes[0].contains("the path and query are not kept"),
            "{notes:?}"
        );

        // Refusals before anything is asked.
        let f = |to: &str, target: &str| -> Vec<(&'static str, String)> {
            super::super::DOMAIN_FIELDS
                .iter()
                .copied()
                .zip(["a.example", "www", "yes", "308", "app", target, to, "no"].map(String::from))
                .collect()
        };
        assert!(
            super::super::domain_redirect(&f("", ""), &doc)
                .unwrap()
                .is_none(),
            "no URL: a plain domain"
        );
        assert!(
            super::super::domain_redirect(&f("https://x.example", "10.0.0.1:80"), &doc)
                .unwrap_err()
                .contains("not both")
        );
        assert!(
            super::super::domain_redirect(&f("javascript:alert(1)", ""), &doc)
                .unwrap_err()
                .contains("https://")
        );
    }

    fn route_doc() -> Value {
        json!({
            "upstreams": [{"id": "app"}, {"id": "shadow"}],
            "routes": [
                {"id": "site", "tenant": "t", "listeners": ["web"], "hosts": ["a.example"],
                 "middlewares": {"compress": true, "rate_limit": {"average": 5, "burst": 10, "key": "consumer"},
                                 "request_headers": {"X-Secret": "s3cret"}},
                 "retry": {"attempts": 3, "backoff_ms": 50, "statuses": [503]},
                 "waf": {"mode": "detect", "exclusions": [{"rule_id": 1}]},
                 "action": {"type": "forward", "upstream": "app", "rewrite": {"type": "strip"}}},
                {"id": "php", "tenant": "t", "listeners": ["web"], "hosts": ["p.example"],
                 "action": {"type": "php", "root": "/var/www/p", "fpm": "unix:/run/fpm.sock"}}
            ]
        })
    }

    fn route_fields(doc: &Value, id: &str) -> Vec<(&'static str, String)> {
        super::super::route_form(doc, Some(id)).unwrap()
    }

    #[test]
    fn the_route_form_shows_and_keeps_policies() {
        let doc = route_doc();
        let f = route_fields(&doc, "site");
        assert_eq!(f[rf::ACTION].1, "forward");
        assert_eq!(f[rf::RETRY].1, "3");
        assert_eq!(f[rf::RETRY_ON].1, "connect, 503");
        assert_eq!(f[rf::RATE].1, "5, 10");
        assert_eq!(f[rf::WAF].1, "detect");
        // Unchanged fields leave the route as it was.
        let mut r = doc["routes"][0].clone();
        apply_action(&mut r, &f, false).unwrap();
        apply_route_policies(&mut r, &f).unwrap();
        assert_eq!(r["retry"]["backoff_ms"], 50, "retry settings kept");
        assert_eq!(r["retry"]["statuses"], json!([503]));
        assert_eq!(
            r["middlewares"]["rate_limit"]["key"], "consumer",
            "key kept"
        );
        assert_eq!(r["waf"]["exclusions"][0]["rule_id"], 1);
        assert_eq!(r["action"]["rewrite"]["type"], "strip");
        assert_eq!(r["middlewares"]["request_headers"]["X-Secret"], "s3cret");
    }

    #[test]
    fn the_route_form_builds_retries_mirrors_limits_waf_and_headers() {
        let doc = route_doc();
        let mut f = route_fields(&doc, "site");
        f[rf::RETRY_ON].1 = "connect, timeout=1500, 502, 503".into();
        f[rf::MIRROR].1 = "shadow".into();
        f[rf::MIRROR_PERCENT].1 = "10".into();
        f[rf::RATE].1 = "20, 40, 2".into();
        f[rf::WAF].1 = "block".into();
        f[rf::HEADERS].1 = "X-Frame-Options: DENY | Cache-Control: max-age=0, no-cache".into();
        let mut r = doc["routes"][0].clone();
        apply_route_policies(&mut r, &f).unwrap();
        assert_eq!(r["retry"]["on_timeout"], true);
        assert_eq!(r["retry"]["per_try_timeout_ms"], 1500);
        assert_eq!(r["retry"]["statuses"], json!([502, 503]));
        assert_eq!(r["mirror"], json!({"upstream": "shadow", "percent": 10}));
        assert_eq!(r["middlewares"]["rate_limit"]["period_seconds"], 2);
        assert_eq!(r["waf"]["mode"], "block");
        assert_eq!(
            r["middlewares"]["response_headers"]["Cache-Control"],
            "max-age=0, no-cache"
        );
        // Emptied fields switch them off.
        for i in [rf::RETRY, rf::RETRY_ON, rf::MIRROR, rf::RATE, rf::HEADERS] {
            f[i].1.clear();
        }
        f[rf::WAF].1 = "off".into();
        apply_route_policies(&mut r, &f).unwrap();
        assert!(r.get("retry").is_none() && r.get("mirror").is_none());
        assert!(r["middlewares"].get("rate_limit").is_none());
        assert_eq!(r["waf"]["mode"], "off", "the policy stays, switched off");
        // Bad input is refused with a reason.
        f[rf::RETRY_ON].1 = "sometimes".into();
        assert!(
            apply_route_policies(&mut r, &f)
                .unwrap_err()
                .contains("attempts")
        );
        f[rf::RETRY].1 = "2".into();
        assert!(
            apply_route_policies(&mut r, &f)
                .unwrap_err()
                .contains("sometimes")
        );
        f[rf::RETRY_ON].1.clear();
        f[rf::RATE].1 = "1".into();
        assert!(apply_route_policies(&mut r, &f).is_err());
        f[rf::RATE].1.clear();
        f[rf::HEADERS].1 = "no colon".into();
        assert!(apply_route_policies(&mut r, &f).is_err());
    }

    #[test]
    fn the_action_field_switches_kinds_and_keeps_others() {
        let doc = route_doc();
        let mut f = route_fields(&doc, "site");
        let mut r = doc["routes"][0].clone();
        f[rf::ACTION].1 = "static".into();
        assert!(
            apply_action(&mut r, &f, false)
                .unwrap_err()
                .contains("root")
        );
        f[rf::ROOT].1 = "/srv/site".into();
        apply_action(&mut r, &f, false).unwrap();
        assert_eq!(r["action"], json!({"type": "static", "root": "/srv/site"}));
        f[rf::ACTION].1 = "redirect_https".into();
        f[rf::STATUS].1 = "301".into();
        apply_action(&mut r, &f, false).unwrap();
        assert_eq!(
            r["action"],
            json!({"type": "redirect_https", "status": 301})
        );
        f[rf::ACTION].1 = "respond".into();
        f[rf::STATUS].1.clear();
        assert!(apply_action(&mut r, &f, false).is_err());
        f[rf::ACTION].1 = "teleport".into();
        assert!(
            apply_action(&mut r, &f, false)
                .unwrap_err()
                .contains("advanced")
        );
        // A php route keeps its action; the root field moves its folder.
        let mut f = route_fields(&doc, "php");
        assert_eq!(f[rf::ACTION].1, "php");
        assert_eq!(f[rf::ROOT].1, "/var/www/p");
        f[rf::ROOT].1 = "/var/www/q".into();
        let mut r = doc["routes"][1].clone();
        apply_action(&mut r, &f, false).unwrap();
        assert_eq!(r["action"]["fpm"], "unix:/run/fpm.sock");
        assert_eq!(r["action"]["root"], "/var/www/q");
    }

    fn upstream_doc() -> Value {
        json!({
            "upstreams": [
                {"id": "app", "tenant": "t", "targets": [{"address": "10.0.0.1:80", "weight": 2}],
                 "timeouts": {"connect_ms": 100}, "health_check": {"path": "/h", "interval_ms": 1000}},
                {"id": "spare", "tenant": "t", "targets": [{"address": "10.0.0.9:80"}], "fallback": "app"},
                {"id": "free", "tenant": "t", "targets": [{"address": "10.0.0.3:80"}]}
            ],
            "routes": [
                {"id": "r1", "action": {"type": "forward", "upstream": "app"}},
                {"id": "r2", "action": {"type": "forward", "upstream": "spare"},
                 "mirror": {"upstream": "app", "percent": 5}}
            ],
            "tcp_routes": [{"id": "db", "upstream": "app"}],
            "api_gateway": {"services": [{"upstream": "app"}]}
        })
    }

    #[test]
    fn an_upstream_in_use_is_not_deleted_and_its_users_are_named() {
        let doc = upstream_doc();
        let users = upstream_users(&doc, "app");
        assert_eq!(
            users,
            vec![
                "route r1",
                "route r2 (mirror)",
                "tcp route db",
                "upstream spare (fallback)",
                "api_gateway.services[0].upstream"
            ]
        );
        let e = without_upstream(&doc, "app").unwrap_err();
        assert!(e.contains("route r1") && e.contains("tcp route db"));
        let new = without_upstream(&doc, "free").unwrap();
        assert_eq!(new["upstreams"].as_array().unwrap().len(), 2);
        assert!(without_upstream(&doc, "gone").is_err());
    }

    #[test]
    fn the_upstream_form_builds_targets_balancing_and_health() {
        let doc = upstream_doc();
        let mut f = upstream_form(&doc, Some("app")).unwrap();
        assert_eq!(f[2].1, "10.0.0.1:80 2");
        assert_eq!(f[4].1, "/h");
        assert_eq!(f[5].1, "1000");
        f[2].1 = "10.0.0.1:80 3, 10.0.0.2:80".into();
        f[3].1 = "least_connections".into();
        f[7].1 = "2/3".into();
        f[8].1 = "4/60".into();
        let new = with_upstream(&doc, Some("app"), &f).unwrap();
        let u = &new["upstreams"][0];
        assert_eq!(
            u["targets"],
            json!([{"address": "10.0.0.1:80", "weight": 3}, {"address": "10.0.0.2:80"}])
        );
        assert_eq!(u["balancing"], "least_connections");
        assert_eq!(u["health_check"]["healthy_threshold"], 2);
        assert_eq!(
            u["passive_health"],
            json!({"max_failures": 4, "ejection_seconds": 60})
        );
        assert_eq!(u["timeouts"]["connect_ms"], 100, "timeouts kept");
        // What the form shows of these is what it was given.
        f[3].1 = "consistent_hash".into();
        for (by, kept) in [
            ("header X-User", json!({"header": "X-User"})),
            ("path", json!("path")),
            ("client", Value::Null),
        ] {
            f[9].1 = by.into();
            f[10].1 = "2xx, 401".into();
            f[11].1 = "db ok".into();
            let new = with_upstream(&doc, Some("app"), &f).unwrap();
            let u = &new["upstreams"][0];
            assert_eq!(u["hash_by"], kept);
            assert_eq!(u["health_check"]["expect_status"], "2xx, 401");
            assert_eq!(u["health_check"]["expect_body"], "db ok");
            let again = upstream_form(&new, Some("app")).unwrap();
            assert_eq!(again[9].1, if by == "client" { "" } else { by });
            assert_eq!((&*again[10].1, &*again[11].1), ("2xx, 401", "db ok"));
            f[10].1 = "204".into();
            let new = with_upstream(&doc, Some("app"), &f).unwrap();
            assert_eq!(new["upstreams"][0]["health_check"]["expect_status"], 204);
        }
        f[9].1 = "header".into();
        assert!(with_upstream(&doc, Some("app"), &f).is_err());
        f[9].1.clear();
        f[3].1 = "least_connections".into();
        // A rename of an upstream in use is refused; a free one renames.
        f[0].1 = "app2".into();
        assert!(
            with_upstream(&doc, Some("app"), &f)
                .unwrap_err()
                .contains("route r1")
        );
        let mut g = upstream_form(&doc, Some("free")).unwrap();
        g[0].1 = "freed".into();
        assert_eq!(
            with_upstream(&doc, Some("free"), &g).unwrap()["upstreams"][2]["id"],
            "freed"
        );
        // New: tenant prefilled; round robin is not written.
        let mut n = upstream_form(&doc, None).unwrap();
        assert_eq!(n[1].1, "t");
        n[0].1 = "new".into();
        assert!(
            with_upstream(&doc, None, &n)
                .unwrap_err()
                .contains("target")
        );
        n[2].1 = "10.1.1.1:80".into();
        let new = with_upstream(&doc, None, &n).unwrap();
        assert_eq!(
            new["upstreams"][3],
            json!({"id": "new", "tenant": "t", "targets": [{"address": "10.1.1.1:80"}]})
        );
        n[0].1 = "app".into();
        assert!(
            with_upstream(&doc, None, &n)
                .unwrap_err()
                .contains("exists")
        );
        n[0].1 = "x".into();
        n[3].1 = "random".into();
        assert!(with_upstream(&doc, None, &n).is_err());
        n[3].1.clear();
        n[2].1 = "10.1.1.1:80 heavy".into();
        assert!(with_upstream(&doc, None, &n).is_err());
    }

    #[test]
    fn rollout_steps_are_sent_as_the_cli_sends_them() {
        let f = fields(&ROLLOUT_FIELDS, &["set", "10%", "10.0.0.9:80"]);
        assert_eq!(
            rollout_request("app", &f).unwrap().0,
            json!({"upstream": "app", "canary": ["10.0.0.9:80"], "percent": 10})
        );
        let f = fields(&ROLLOUT_FIELDS, &["promote", "", "a:1, b:2"]);
        assert_eq!(rollout_request("app", &f).unwrap().0["percent"], 100);
        let f = fields(&ROLLOUT_FIELDS, &["abort", "", "a:1"]);
        assert_eq!(rollout_request("app", &f).unwrap().0["percent"], 0);
        assert!(rollout_request("app", &fields(&ROLLOUT_FIELDS, &["set", "101", "a:1"])).is_err());
        assert!(rollout_request("app", &fields(&ROLLOUT_FIELDS, &["set", "5", ""])).is_err());
        assert!(rollout_request("app", &fields(&ROLLOUT_FIELDS, &["jump", "5", "a:1"])).is_err());
    }

    #[test]
    fn the_middleware_builder_sets_and_removes_each_kind() {
        let doc = route_doc();
        let f = |k: MwKind, v: &[&str]| fields(k.fields(), v);
        let v = middleware_values(&doc, "site", MwKind::RequestHeaders).unwrap();
        assert_eq!(
            v,
            vec![format!("X-Secret: {KEPT}")],
            "request header values never shown"
        );
        let new = with_middleware(
            &doc,
            "site",
            MwKind::RequestHeaders,
            &f(MwKind::RequestHeaders, &["X-Secret: (kept) | X-New: 1"]),
            None,
        )
        .unwrap();
        assert_eq!(
            new["routes"][0]["middlewares"]["request_headers"]["X-Secret"],
            "s3cret"
        );
        assert!(
            with_middleware(
                &doc,
                "site",
                MwKind::RequestHeaders,
                &f(MwKind::RequestHeaders, &["X-Other: (kept)"]),
                None
            )
            .is_err()
        );
        let new = with_middleware(
            &doc,
            "site",
            MwKind::RateLimit,
            &f(MwKind::RateLimit, &["7", "14", ""]),
            None,
        )
        .unwrap();
        assert_eq!(
            new["routes"][0]["middlewares"]["rate_limit"],
            json!({"average": 7, "burst": 14, "key": "consumer"})
        );
        let new = with_middleware(
            &doc,
            "site",
            MwKind::Redirect,
            &f(MwKind::Redirect, &["https://www.a.example", "301"]),
            None,
        )
        .unwrap();
        assert_eq!(
            new["routes"][0]["middlewares"]["redirect"],
            json!({"to": "https://www.a.example", "permanent": true, "status": 301})
        );
        assert!(
            with_middleware(
                &doc,
                "site",
                MwKind::Redirect,
                &f(MwKind::Redirect, &["www.a.example", ""]),
                None
            )
            .is_err()
        );
        // Basic auth takes the API's hash; never a password.
        let ba = f(MwKind::BasicAuth, &["ops", ""]);
        assert!(with_middleware(&doc, "site", MwKind::BasicAuth, &ba, None).is_err());
        let new =
            with_middleware(&doc, "site", MwKind::BasicAuth, &ba, Some("$2b$12$abc")).unwrap();
        let new =
            with_middleware(&new, "site", MwKind::BasicAuth, &ba, Some("$2b$12$def")).unwrap();
        assert_eq!(
            new["routes"][0]["middlewares"]["basic_auth"],
            json!([{"username": "ops", "hash": "$2b$12$def"}])
        );
        let new = with_middleware(
            &doc,
            "site",
            MwKind::IpAllowlist,
            &f(MwKind::IpAllowlist, &["10.0.0.0/8, 192.0.2.1"]),
            None,
        )
        .unwrap();
        assert_eq!(
            new["routes"][0]["middlewares"]["ip_allowlist"],
            json!(["10.0.0.0/8", "192.0.2.1"])
        );
        let new = with_middleware(
            &doc,
            "site",
            MwKind::Cache,
            &f(MwKind::Cache, &["wordpress", "60", ""]),
            None,
        )
        .unwrap();
        assert_eq!(
            new["routes"][0]["middlewares"]["cache"],
            json!({"preset": "wordpress", "default_ttl_seconds": 60})
        );
        let new =
            with_middleware(&doc, "site", MwKind::Waf, &f(MwKind::Waf, &["block"]), None).unwrap();
        assert_eq!(new["routes"][0]["waf"]["mode"], "block");
        assert_eq!(new["routes"][0]["waf"]["exclusions"][0]["rule_id"], 1);
        // Removing takes it out of the order and switch lists too.
        let mut d = doc.clone();
        d["routes"][0]["middlewares"]["order"] = json!(["rate_limit", "ip_allowlist"]);
        d["routes"][0]["middlewares"]["disabled"] = json!(["rate_limit"]);
        let new = without_middleware(&d, "site", MwKind::RateLimit).unwrap();
        let m = &new["routes"][0]["middlewares"];
        assert!(m.get("rate_limit").is_none() && m.get("disabled").is_none());
        assert_eq!(m["order"], json!(["ip_allowlist"]));
        assert!(without_middleware(&doc, "site", MwKind::Cache).is_err());
        assert!(without_middleware(&doc, "php", MwKind::Waf).is_err());
        let new = without_middleware(&doc, "site", MwKind::Waf).unwrap();
        assert!(new["routes"][0].get("waf").is_none());
        // The last middleware removed takes the object with it.
        let one = json!({"routes": [{"id": "r", "middlewares": {"compress": true},
                                     "action": {"type": "forward", "upstream": "u"}}]});
        assert!(
            without_middleware(&one, "r", MwKind::Compress).unwrap()["routes"][0]
                .get("middlewares")
                .is_none()
        );
        assert!(MwKind::parse("cors").unwrap_err().contains("advanced"));
        assert_eq!(MwKind::parse(" Basic_Auth ").unwrap(), MwKind::BasicAuth);
    }

    #[test]
    fn scopes_open_and_replace_their_part() {
        let doc = route_doc();
        let r = scope_value(&doc, &Scope::Route("site".into())).unwrap();
        assert_eq!(r["id"], "site");
        let m = scope_value(&doc, &Scope::Middlewares("php".into())).unwrap();
        assert_eq!(m, json!({}));
        let new = with_scope_value(
            &doc,
            &Scope::Middlewares("php".into()),
            json!({"compress": true}),
        )
        .unwrap();
        assert_eq!(new["routes"][1]["middlewares"]["compress"], true);
        let new = with_scope_value(&doc, &Scope::Middlewares("site".into()), json!({})).unwrap();
        assert!(new["routes"][0].get("middlewares").is_none());
        let mut edited = r.clone();
        edited["id"] = json!("php");
        assert!(with_scope_value(&doc, &Scope::Route("site".into()), edited).is_err());
        let mut edited = r;
        edited["id"] = json!("site2");
        let new = with_scope_value(&doc, &Scope::Route("site".into()), edited).unwrap();
        assert_eq!(new["routes"][0]["id"], "site2");
        assert!(with_scope_value(&doc, &Scope::Whole, json!([])).is_err());
        assert!(scope_value(&doc, &Scope::Upstream("nope".into())).is_err());
    }

    #[test]
    fn redacted_values_never_reach_a_file_and_come_back_on_import() {
        let doc = json!({"routes": [{"id": "r", "middlewares": {
            "basic_auth": [{"username": "ops", "hash": "$2b$12$secret"}],
            "request_headers": {"Authorization": "Bearer abc"}}}]});
        let out = redacted(&doc);
        let text = serde_json::to_string(&out).unwrap();
        assert!(!text.contains("secret") && !text.contains("Bearer"));
        // Unchanged redacted values are restored from the running document,
        // also when routes are reordered.
        let mut edited = json!({"routes": [{"id": "new"}]});
        edited["routes"]
            .as_array_mut()
            .unwrap()
            .push(out["routes"][0].clone());
        let back = restore_redacted(&edited, &doc).unwrap();
        assert_eq!(
            back["routes"][1]["middlewares"]["basic_auth"][0]["hash"],
            "$2b$12$secret"
        );
        assert_eq!(
            back["routes"][1]["middlewares"]["request_headers"]["Authorization"],
            "Bearer abc"
        );
        // A redacted value with nothing behind it is refused.
        let bad = json!({"routes": [{"id": "x", "middlewares": {"basic_auth": [{"username": "a", "hash": "(redacted)"}]}}]});
        assert!(
            restore_redacted(&bad, &doc)
                .unwrap_err()
                .contains("type the value")
        );
        // An export of GET /config is accepted as it is.
        let wrapped = serde_json::to_vec(&json!({"version": 3, "document": out})).unwrap();
        assert_eq!(parse_config_text(&wrapped, &doc).unwrap(), doc);
        assert!(parse_config_text(b"[1]", &doc).is_err());
        assert!(parse_config_text(b"{", &doc).unwrap_err().contains("JSON"));
    }

    #[test]
    fn only_redacted_places_are_restored_and_by_name() {
        let doc = json!({
            "upstreams": [{"id": "app", "targets": [{"address": "10.0.0.1:80"}]},
                          {"id": "other", "targets": [{"address": "10.0.0.9:80"}]}],
            "routes": [{"id": "r", "action": {"type": "forward", "upstream": "app"},
                "middlewares": {
                    "basic_auth": [{"username": "ops", "hash": "$2b$12$ops"},
                                   {"username": "dev", "hash": "$2b$12$dev"}],
                    "request_headers": {"Authorization": "Bearer abc", "X-Key": "k1"},
                    "response_headers": {"X-Note": "(redacted)"}}}]});
        let out = redacted(&doc);
        assert_eq!(
            out["routes"][0]["middlewares"]["response_headers"]["X-Note"],
            REDACTED
        );

        // Users reordered: each hash follows its user name, not its position.
        let mut e = out.clone();
        e["routes"][0]["middlewares"]["basic_auth"]
            .as_array_mut()
            .unwrap()
            .reverse();
        // Headers in another order (objects are matched by name).
        let h = e["routes"][0]["middlewares"]["request_headers"].clone();
        e["routes"][0]["middlewares"]["request_headers"] =
            json!({"X-Key": h["X-Key"], "Authorization": h["Authorization"]});
        let back = restore_redacted(&e, &doc).unwrap();
        let users = &back["routes"][0]["middlewares"]["basic_auth"];
        assert_eq!(users[0], json!({"username": "dev", "hash": "$2b$12$dev"}));
        assert_eq!(users[1], json!({"username": "ops", "hash": "$2b$12$ops"}));
        assert_eq!(
            back["routes"][0]["middlewares"]["request_headers"],
            json!({"Authorization": "Bearer abc", "X-Key": "k1"})
        );
        // "(redacted)" where the API never redacts stays as typed.
        assert_eq!(
            back["routes"][0]["middlewares"]["response_headers"]["X-Note"],
            REDACTED
        );

        // A renamed user keeps no one else's hash.
        let mut e = out.clone();
        e["routes"][0]["middlewares"]["basic_auth"][0]["username"] = json!("admin");
        assert!(
            restore_redacted(&e, &doc)
                .unwrap_err()
                .contains("type the value")
        );
        // A renamed header keeps no value either.
        let mut e = out.clone();
        e["routes"][0]["middlewares"]["request_headers"] = json!({"Proxy-Authorization": REDACTED});
        assert!(
            restore_redacted(&e, &doc)
                .unwrap_err()
                .contains("type the value")
        );
    }

    #[test]
    fn a_kept_credential_never_follows_a_new_target() {
        let doc = json!({
            "upstreams": [{"id": "app", "targets": [{"address": "10.0.0.1:80"}]},
                          {"id": "other", "targets": [{"address": "10.0.0.9:80"}]}],
            "routes": [{"id": "r", "action": {"type": "forward", "upstream": "app"},
                "middlewares": {"basic_auth": [{"username": "ops", "hash": "$2b$12$ops"}],
                                "request_headers": {"Authorization": "Bearer abc"}}}]});
        let out = redacted(&doc);
        // The route now forwards to another upstream.
        let mut e = out.clone();
        e["routes"][0]["action"]["upstream"] = json!("other");
        let err = restore_redacted(&e, &doc).unwrap_err();
        assert!(
            err.contains("route r") && err.contains("type the header value"),
            "{err}"
        );
        // With the header typed again it is accepted.
        e["routes"][0]["middlewares"]["request_headers"]["Authorization"] = json!("Bearer new");
        let back = restore_redacted(&e, &doc).unwrap();
        assert_eq!(
            back["routes"][0]["middlewares"]["basic_auth"][0]["hash"],
            "$2b$12$ops"
        );
        // The upstream itself now points elsewhere.
        let mut e = out.clone();
        e["upstreams"][0]["targets"] = json!([{"address": "203.0.113.7:80"}]);
        assert!(
            restore_redacted(&e, &doc)
                .unwrap_err()
                .contains("another target")
        );
        // Editing a single route: the same rule on its own action.
        let route = &doc["routes"][0];
        let mut e = redacted(route);
        e["action"] = json!({"type": "forward", "upstream": "other"});
        assert!(
            restore_redacted(&e, route)
                .unwrap_err()
                .contains("another target")
        );
        // A basic-auth hash protects the route itself: kept across a new target.
        let mut e = redacted(route);
        e["action"] = json!({"type": "forward", "upstream": "other"});
        e["middlewares"]["request_headers"] = json!({"Authorization": "Bearer typed"});
        assert_eq!(
            restore_redacted(&e, route).unwrap()["middlewares"]["basic_auth"][0]["hash"],
            "$2b$12$ops"
        );
        // Unchanged targets: everything is restored.
        assert_eq!(restore_redacted(&out, &doc).unwrap(), doc);
    }

    #[test]
    fn files_are_read_only_when_regular_and_written_only_when_new() {
        let dir = std::env::temp_dir().join(format!(
            "ployrix-manage-test-{}",
            ployrix_security::random_token().unwrap()
        ));
        std::fs::create_dir(&dir).unwrap();
        let f = dir.join("conf.json");
        write_new_private(&f, b"{}").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&f).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(write_new_private(&f, b"{}").is_err(), "never overwritten");
        assert_eq!(read_regular(&f, 10).unwrap(), b"{}");
        assert!(read_regular(&f, 1).unwrap_err().contains("larger"));
        assert!(read_regular(&dir, 10).unwrap_err().contains("regular"));
        #[cfg(unix)]
        {
            let link = dir.join("link.json");
            std::os::unix::fs::symlink(&f, &link).unwrap();
            assert!(read_regular(&link, 10).unwrap_err().contains("regular"));
            let tar = dir.join("site.tar");
            std::os::unix::fs::symlink(&f, &tar).unwrap();
            assert!(archive_check(&tar).unwrap_err().contains("regular"));
        }
        let zip = dir.join("site.zip");
        write_new_private(&zip, b"PK").unwrap();
        assert_eq!(archive_check(&zip).unwrap(), 2);
        let empty = dir.join("e.tgz");
        write_new_private(&empty, b"").unwrap();
        assert!(archive_check(&empty).unwrap_err().contains("empty"));
        assert!(archive_check(&f).unwrap_err().contains(".zip"));
        assert!(
            archive_check(Path::new("site.zip"))
                .unwrap_err()
                .contains("absolute")
        );
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(absolute("rel/x", "the file").is_err());
        assert_eq!(size_text(2 << 20), "2.0 MiB");
        assert_eq!(size_text(10), "10 bytes");
    }

    #[test]
    fn migration_input_and_report_lines() {
        let f = fields(&MIGRATE_FIELDS, &["NGINX", "/etc/nginx/nginx.conf", ""]);
        assert_eq!(
            migrate_input(&f).unwrap(),
            MigrateInput {
                source: "nginx".into(),
                file: "/etc/nginx/nginx.conf".into(),
                tenant: None
            }
        );
        assert!(migrate_input(&fields(&MIGRATE_FIELDS, &["haproxy", "/x", ""])).is_err());
        assert!(migrate_input(&fields(&MIGRATE_FIELDS, &["caddy", "x.json", ""])).is_err());
        let lines = report_lines(&json!({"routes": 2, "upstreams": 1, "not_converted": [
            {"at": "server a", "what": "auth_basic", "reason": "password file", "harmless": false},
            {"at": "http", "what": "sendfile", "reason": "default", "harmless": true}]}));
        assert!(
            lines[0].starts_with("2 route(s) and 1 upstream(s) converted; 1 item(s) to review, 1")
        );
        assert_eq!(lines.len(), 2);
        assert!(lines[1].contains("auth_basic") && lines[1].contains("server a"));
        assert!(report_lines(&Value::Null).is_empty());
    }

    #[test]
    fn invites_and_uploads_say_what_happened() {
        assert!(invite_request(&fields(&INVITE_FIELDS, &["edge-2", ""])).is_err());
        assert_eq!(
            invite_request(&fields(&INVITE_FIELDS, &["edge-2", "10.0.0.2:9901"])).unwrap(),
            json!({"name": "edge-2", "address": "10.0.0.2:9901"})
        );
        let v = invite_view(
            &json!({"name": "edge-2", "code": "ABC-DEF", "expires_at": 100}),
            "https://panel.example/",
        );
        assert!(v.contains(&"  ABC-DEF".to_owned()));
        assert!(v.contains(
            &"  ployrix-gateway-admin node enroll --panel https://panel.example/".to_owned()
        ));
        assert!(
            !v.iter().any(|l| l.contains("enroll") && l.contains("ABC")),
            "never an argument"
        );
        let s = upload_summary(
            "blog",
            &json!({"id": "r1", "files": 3, "bytes": 10, "skipped": 1}),
        );
        assert_eq!(
            s,
            "release r1 of blog: 3 file(s), 10 bytes, 1 hidden entries left out; s serves it on a route"
        );
    }

    #[test]
    fn the_editor_command_is_split_without_a_shell() {
        assert_eq!(
            editor_command(Some("code -w"), Some("nano")),
            vec!["code", "-w"]
        );
        assert_eq!(editor_command(Some("  "), Some("nano")), vec!["nano"]);
        assert_eq!(editor_command(None, None), vec!["vi"]);
        assert_eq!(
            editor_command(Some("vim; rm -rf /"), None),
            vec!["vim;", "rm", "-rf", "/"],
            "words are arguments, never shell syntax"
        );
    }
}
