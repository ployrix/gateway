//! What is wrong with the folder a site is to be served from. Visitors of
//! one that cannot be opened only see pages that are not there, so it is
//! said with the plan. The gateway looks: it is the one that has to open the
//! folder, as its own account, perhaps in another container or on another
//! machine than the panel.

use crate::gateway::GatewayApi;
use serde::Deserialize;
use serde_json::{Value, json};

/// A route that answers from a folder.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Site<'a> {
    route: &'a str,
    root: &'a str,
    php: bool,
}

/// What the gateway found (its `POST /folder`).
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Look {
    state: String,
    error: Option<String>,
    start: Vec<String>,
    unreadable: Vec<String>,
}

impl<'a> Site<'a> {
    pub(crate) fn of(route: &'a Value) -> Option<Self> {
        let action = &route["action"];
        Some(Self {
            route: route["id"].as_str()?,
            root: action["root"].as_str()?,
            php: match action["type"].as_str()? {
                "static" => false,
                "php" => true,
                _ => return None,
            },
        })
    }

    /// What keeps visitors from the site. `None` also where the gateway
    /// cannot be asked: one of an earlier version has no such question.
    pub(crate) async fn problem(self, gateway: &GatewayApi) -> Option<String> {
        let ask = json!({"path": self.root}).to_string().into_bytes();
        let answer = gateway.call(http::Method::POST, "/folder", Some(ask)).await;
        let answer = answer.ok().filter(|a| a.status.is_success())?;
        self.says(&answer.read()?)
    }

    fn says(self, look: &Look) -> Option<String> {
        let Self { route, root, php } = self;
        let starts_with = |file: &str| look.start.iter().any(|f| f == file);
        Some(match look.state.as_str() {
            "missing" => format!(
                "there is no folder {root} where the gateway runs: the site answers 404 until there is one"
            ),
            "refused" => format!(
                "the gateway cannot open the folder {root} ({}): the site answers 404. Its account has to be let into every folder on the way",
                crate::gateway::line(look.error.as_deref().unwrap_or("refused"))
            ),
            "silent" => format!(
                "the storage that {root} is on gives the gateway no answer: the site answers 503 until it does"
            ),
            "open" if starts_with("index.html") || php && starts_with("index.php") => return None,
            "open" if !look.unreadable.is_empty() => format!(
                "the gateway may not read {root}/{}: / answers 404 until its account may",
                crate::gateway::line(&look.unreadable.join(" and "))
            ),
            "open" if starts_with("index.php") => format!(
                "{root} has an index.php and no index.html. This site sends files, PHP is not run: / answers 404. `ployrix-gateway app setup {route} wordpress --root {} --fpm unix:/run/php/php-fpm.sock` (in the panel: App, on the route) makes it run",
                for_a_shell(root)
            ),
            "open" if php => format!(
                "there is neither index.php nor index.html in {root}: / answers 404 until there is one"
            ),
            "open" => format!("there is no index.html in {root}: / answers 404 until there is one"),
            _ => return None,
        })
    }
}

/// A path as one word of a command.
fn for_a_shell(path: &str) -> String {
    let plain = |c: char| c.is_alphanumeric() || "/._-+@:,".contains(c);
    if path.chars().all(plain) {
        return path.to_owned();
    }
    format!("'{}'", path.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_keeps_visitors_from_a_folder_is_named() {
        let route = |kind: &str, root: &str| json!({"id": "domain-shop", "action": {"type": kind, "root": root}});
        let says = |kind: &str, root: &str, look: Value| {
            let route = route(kind, root);
            let look: Look = serde_json::from_value(look).expect("answer");
            Site::of(&route).expect("a folder").says(&look)
        };
        let open = |start: &[&str], unreadable: &[&str]| json!({"state": "open", "start": start, "unreadable": unreadable});
        for (kind, look, said) in [
            ("static", open(&["index.html"], &[]), None),
            ("static", open(&["index.html", "index.php"], &[]), None),
            ("php", open(&["index.php"], &["index.html"]), None),
            ("php", open(&["index.html"], &[]), None),
            (
                "static",
                open(&["index.php"], &["index.html"]),
                Some("may not read /srv/www/index.html"),
            ),
            ("static", open(&[], &[]), Some("no index.html in /srv/www")),
            (
                "php",
                open(&[], &[]),
                Some("neither index.php nor index.html in /srv/www"),
            ),
            (
                "static",
                json!({"state": "missing", "error": "No such file or directory (os error 2)"}),
                Some("there is no folder /srv/www where the gateway runs"),
            ),
            (
                "php",
                json!({"state": "refused", "error": "Permission\u{1b} denied (os error 13)"}),
                Some("cannot open the folder /srv/www (Permission denied (os error 13))"),
            ),
            (
                "static",
                json!({"state": "silent"}),
                Some("the site answers 503"),
            ),
            // One this version does not know.
            ("static", json!({"state": "moved"}), None),
        ] {
            let found = says(kind, "/srv/www", look.clone());
            assert_eq!(found.is_some(), said.is_some(), "{kind} {look}: {found:?}");
            if let (Some(found), Some(said)) = (found, said) {
                assert!(found.contains(said), "{said}: {found}");
            }
        }
        // The command works as it is written.
        for (root, word) in [
            ("/srv/www/wp", "--root /srv/www/wp --fpm"),
            ("/srv/my docs", "--root '/srv/my docs' --fpm"),
            ("/srv/it's; id", r"--root '/srv/it'\''s; id' --fpm"),
        ] {
            let said = says("static", root, open(&["index.php"], &[])).expect("PHP");
            assert!(
                said.contains(&format!("app setup domain-shop wordpress {word}")),
                "{said}"
            );
        }
        for other in [
            json!({"id": "a", "action": {"type": "forward", "upstream": "u"}}),
            json!({"id": "a", "action": {"type": "static"}}),
        ] {
            assert!(Site::of(&other).is_none());
        }
    }
}
