//! Application presets: one route set up for a known kind of application
//! (WordPress, WooCommerce, Laravel, Node, a single-page app, a static
//! site) from the gateway's own building blocks: the `php`, `static` and
//! `forward` actions and the WordPress cache, browser-cache and login-guard
//! presets. Typically applied to the route the domain wizard made.
//!
//! Nothing is applied here: [`plan`] returns the changed document, which
//! clients preview and apply with `PUT /config` and its version as `base`.
//! The route's other settings (hosts, listeners, other middlewares, WAF
//! policy, matches) are kept.

use serde::Deserialize;
use serde_json::{Map, Value, json};

/// Kinds of application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum App {
    Wordpress,
    Woocommerce,
    Laravel,
    Node,
    Spa,
    Static,
}

impl App {
    fn php(self) -> bool {
        matches!(self, Self::Wordpress | Self::Woocommerce | Self::Laravel)
    }
    fn files(self) -> bool {
        self.php() || matches!(self, Self::Spa | Self::Static)
    }
    fn label(self) -> &'static str {
        match self {
            Self::Wordpress => "WordPress",
            Self::Woocommerce => "WooCommerce",
            Self::Laravel => "Laravel",
            Self::Node => "Node",
            Self::Spa => "single-page app",
            Self::Static => "static site",
        }
    }
}

/// What the operator asks for.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// The route to set up.
    pub route: String,
    pub app: App,
    /// Document root as the gateway sees it (PHP, SPA and static).
    #[serde(default)]
    pub root: Option<String>,
    /// PHP-FPM: `unix:/run/php/fpm.sock` or `host:port`.
    #[serde(default)]
    pub fpm: Option<String>,
    /// Document root as PHP-FPM sees it, when it differs (another container).
    #[serde(default)]
    pub fpm_root: Option<String>,
    /// Node: an existing upstream...
    #[serde(default)]
    pub upstream: Option<String>,
}

/// The changed document and plain-language notes.
#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    pub document: Value,
    pub notes: Vec<String>,
}

fn arr(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

/// The document with route `r.route` set up for `r.app`.
pub fn plan(doc: &Value, r: &Request) -> Result<Plan, String> {
    let label = r.app.label();
    let root = r.root.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let fpm = r.fpm.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if r.app.files() {
        match root {
            Some(p) if p.starts_with('/') => {}
            Some(_) => return Err("root: an absolute path as the gateway sees it".into()),
            None => return Err(format!("a {label} needs its document root")),
        }
    } else if root.is_some() {
        return Err(format!(
            "a {label} is proxied: give an upstream, not a root"
        ));
    }
    if r.app.php() && fpm.is_none() {
        return Err(format!(
            "{label} needs PHP-FPM: unix:/run/php/php-fpm.sock or host:9000"
        ));
    }
    if !r.app.php() && (fpm.is_some() || r.fpm_root.is_some()) {
        return Err(format!("a {label} does not run PHP"));
    }
    let has_cache = doc.get("cache").is_some_and(|c| !c.is_null());
    let mut doc = doc.clone();
    let upstream = match (r.app, r.upstream.as_deref()) {
        (App::Node, Some(u)) if arr(&doc["upstreams"]).any(|x| x["id"] == u) => Some(u.to_owned()),
        (App::Node, Some(u)) => return Err(format!("no upstream named {u}")),
        (App::Node, None) => None,
        (_, Some(_)) => return Err(format!("a {label} is served from files, not an upstream")),
        (_, None) => None,
    };
    let route = doc["routes"]
        .as_array_mut()
        .and_then(|l| l.iter_mut().find(|x| x["id"] == r.route.as_str()))
        .ok_or_else(|| format!("no route named {}", r.route))?;
    let mut notes = vec![format!("route {} serves a {label}", r.route)];
    let action = match r.app {
        App::Wordpress | App::Woocommerce | App::Laravel => {
            let mut a = json!({
                "type": "php",
                "root": root,
                "fpm": fpm,
                "index": ["index.php", "index.html"],
                "front_controller": "/index.php",
            });
            if let Some(fr) = r
                .fpm_root
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                a["fpm_root"] = json!(fr);
            }
            if r.app == App::Laravel {
                if !root.is_some_and(|p| p.trim_end_matches('/').ends_with("/public")) {
                    notes.push("Laravel's document root is usually the public/ folder".into());
                }
            } else {
                a["no_php_under"] = json!(["/wp-content/uploads"]);
                notes.push("PHP files under /wp-content/uploads never run".into());
            }
            a
        }
        App::Spa => json!({"type": "static", "root": root, "fallback": "/index.html"}),
        App::Static => json!({"type": "static", "root": root}),
        App::Node => {
            let current = route["action"]["upstream"].as_str().map(str::to_owned);
            let Some(u) = upstream.or(current) else {
                return Err("a Node app needs an upstream (the route has none)".into());
            };
            json!({"type": "forward", "upstream": u})
        }
    };
    if r.app == App::Spa {
        notes.push("paths with no file answer /index.html (client-side routing)".into());
    }
    route["action"] = action;
    if !route["middlewares"].is_object() {
        route["middlewares"] = Value::Object(Map::new());
    }
    let mw = route["middlewares"]
        .as_object_mut()
        .ok_or("the route's middlewares are not an object")?;
    // A redirect would answer before the application: a preset is for the
    // route that serves it.
    if mw.contains_key("redirect") {
        return Err(format!(
            "route {} redirects to another origin; set up the route it redirects to",
            r.route
        ));
    }
    mw.insert("compress".into(), Value::Bool(true));
    match r.app {
        App::Wordpress | App::Woocommerce => {
            mw.insert("browser_cache".into(), json!({"preset": "wordpress"}));
            mw.insert("login_guard".into(), json!({"preset": "wordpress"}));
            notes.push("repeated failed logins at /wp-login.php are refused for a while".into());
            let preset = if r.app == App::Woocommerce {
                "woocommerce"
            } else {
                "wordpress"
            };
            if has_cache {
                mw.insert("cache".into(), json!({"preset": preset}));
                notes.push(format!(
                    "pages are cached with the {preset} rules (signed-in visitors, admin and carts bypass)"
                ));
            } else {
                notes.push(
                    "the response cache is off; turn it on (Cache) to cache pages for visitors"
                        .into(),
                );
            }
        }
        App::Laravel | App::Spa | App::Static => {
            mw.insert("browser_cache".into(), json!({"preset": "static"}));
        }
        App::Node => {}
    }
    Ok(Plan {
        document: doc,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc() -> Value {
        json!({
            "version": 1,
            "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
            "upstreams": [{"id": "app", "tenant": "t", "targets": [{"address": "127.0.0.1:3000"}]},
                          {"id": "api", "tenant": "t", "targets": [{"address": "127.0.0.1:4000"}]}],
            "routes": [
                {"id": "site", "tenant": "t", "listeners": ["web"], "hosts": ["example.com"],
                 "action": {"type": "forward", "upstream": "app"},
                 "middlewares": {"ip_allowlist": ["10.0.0.0/8"]}},
                {"id": "alias", "tenant": "t", "listeners": ["web"], "hosts": ["www.example.com"],
                 "action": {"type": "forward", "upstream": "app"},
                 "middlewares": {"redirect": {"to": "http://example.com"}}}
            ]
        })
    }

    fn req(app: App) -> Request {
        Request {
            route: "site".into(),
            app,
            root: None,
            fpm: None,
            fpm_root: None,
            upstream: None,
        }
    }

    fn route<'a>(d: &'a Value, id: &str) -> &'a Value {
        arr(&d["routes"]).find(|r| r["id"] == id).expect("route")
    }

    fn valid(d: &Value) {
        let bytes = serde_json::to_vec(d).expect("json");
        if let Err(e) = ployrix_gateway_config::GatewayConfig::from_json(&bytes) {
            panic!("not valid: {e}\n{d:#}");
        }
    }

    #[test]
    fn wordpress_runs_php_with_its_guards_and_keeps_other_settings() {
        let mut r = req(App::Wordpress);
        r.root = Some("/srv/wp".into());
        r.fpm = Some("unix:/run/php/fpm.sock".into());
        let p = plan(&doc(), &r).expect("plan");
        valid(&p.document);
        let s = route(&p.document, "site");
        assert_eq!(s["action"]["type"], "php");
        assert_eq!(s["action"]["front_controller"], "/index.php");
        assert_eq!(s["action"]["no_php_under"], json!(["/wp-content/uploads"]));
        assert_eq!(
            s["middlewares"]["login_guard"],
            json!({"preset": "wordpress"})
        );
        assert_eq!(
            s["middlewares"]["browser_cache"],
            json!({"preset": "wordpress"})
        );
        assert_eq!(
            s["middlewares"]["ip_allowlist"],
            json!(["10.0.0.0/8"]),
            "kept"
        );
        assert_eq!(s["hosts"], json!(["example.com"]), "kept");
        // No response cache configured: not added, and the notes say so.
        assert!(s["middlewares"].get("cache").is_none());
        assert!(p.notes.iter().any(|n| n.contains("cache is off")));
    }

    #[test]
    fn woocommerce_uses_the_shop_cache_rules_when_the_cache_is_on() {
        let mut d = doc();
        d["cache"] = json!({"memory_bytes": 67_108_864});
        let mut r = req(App::Woocommerce);
        r.root = Some("/srv/shop".into());
        r.fpm = Some("127.0.0.1:9000".into());
        let p = plan(&d, &r).expect("plan");
        valid(&p.document);
        assert_eq!(
            route(&p.document, "site")["middlewares"]["cache"],
            json!({"preset": "woocommerce"})
        );
    }

    #[test]
    fn laravel_spa_static_and_node() {
        let mut r = req(App::Laravel);
        r.root = Some("/srv/app".into());
        r.fpm = Some("127.0.0.1:9000".into());
        let p = plan(&doc(), &r).expect("laravel");
        valid(&p.document);
        assert!(p.notes.iter().any(|n| n.contains("public/")));
        assert!(
            route(&p.document, "site")["action"]
                .get("no_php_under")
                .is_none()
        );

        let mut r = req(App::Spa);
        r.root = Some("/srv/spa".into());
        let p = plan(&doc(), &r).expect("spa");
        valid(&p.document);
        let s = route(&p.document, "site");
        assert_eq!(
            s["action"],
            json!({"type": "static", "root": "/srv/spa", "fallback": "/index.html"})
        );
        assert_eq!(
            s["middlewares"]["browser_cache"],
            json!({"preset": "static"})
        );

        let mut r = req(App::Static);
        r.root = Some("/srv/www".into());
        let p = plan(&doc(), &r).expect("static");
        valid(&p.document);

        let mut r = req(App::Node);
        r.upstream = Some("api".into());
        let p = plan(&doc(), &r).expect("node");
        valid(&p.document);
        let s = route(&p.document, "site");
        assert_eq!(s["action"], json!({"type": "forward", "upstream": "api"}));
        assert_eq!(s["middlewares"]["compress"], true);
        // Without an upstream, the route's own is kept.
        let p = plan(&doc(), &req(App::Node)).expect("node, same upstream");
        assert_eq!(route(&p.document, "site")["action"]["upstream"], "app");
    }

    #[test]
    fn refusals_say_what_is_missing() {
        let e = |r: &Request| plan(&doc(), r).unwrap_err();
        assert!(e(&req(App::Wordpress)).contains("document root"));
        let mut r = req(App::Wordpress);
        r.root = Some("srv/wp".into());
        assert!(e(&r).contains("absolute"));
        r.root = Some("/srv/wp".into());
        assert!(e(&r).contains("PHP-FPM"));
        let mut r = req(App::Static);
        r.root = Some("/srv".into());
        r.fpm = Some("127.0.0.1:9000".into());
        assert!(e(&r).contains("does not run PHP"));
        let mut r = req(App::Node);
        r.upstream = Some("nope".into());
        assert!(e(&r).contains("no upstream"));
        let mut r = req(App::Node);
        r.root = Some("/srv".into());
        assert!(e(&r).contains("proxied"));
        let mut r = req(App::Static);
        r.root = Some("/srv".into());
        r.route = "missing".into();
        assert!(e(&r).contains("no route"));
        r.route = "alias".into();
        assert!(e(&r).contains("redirects"));
    }
}
