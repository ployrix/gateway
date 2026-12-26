//! Whether a redirect leads its visitors round in circles: a URL is followed
//! through a document as the gateway would answer it. The scheme and the port
//! give the listener, there the most exact host is asked first and then the
//! closest path, and every redirect is a step.

use std::collections::HashSet;
use std::fmt;

use ployrix_gateway_config::REQUESTED_HOST;
use ployrix_gateway_config::path_regex::PathRegex;
use serde_json::Value;

use super::{address, covers, is_set, list, strs};
use crate::topology;

/// A longer path comes of a redirect that adds to it each time round.
const LONGEST: usize = 2048;

/// So many addresses are followed, where a redirect that adds to the path
/// differs by listener. Nobody goes that far without a circle.
const MOST: usize = 4096;

/// Where a visitor of a circle came to a route that was asked about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Met {
    pub(super) host: String,
    pub(super) route: String,
}

/// An address as a visitor asks for it. Not its query: a route that looks at
/// that cannot be followed anyway.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct At {
    https: bool,
    host: String,
    port: u16,
    path: String,
}

impl fmt::Display for At {
    /// Its website alone.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (scheme, usual) = if self.https {
            ("https", 443)
        } else {
            ("http", 80)
        };
        write!(f, "{scheme}://{}", self.host)?;
        if self.port == usual {
            Ok(())
        } else {
            write!(f, ":{}", self.port)
        }
    }
}

/// One redirect on the way.
#[derive(Debug)]
pub(super) struct Step {
    from: At,
    to: At,
    listener: String,
    pub(super) route: String,
    /// Whether a route names the host that is asked for; otherwise it is one
    /// for every host.
    pub(super) known: bool,
}

impl Step {
    /// The host that was asked for.
    pub(super) fn host(&self) -> &str {
        &self.from.host
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            from,
            to,
            listener,
            route,
            ..
        } = self;
        write!(
            f,
            "on listener {listener}, route {route} leads from {from} to {to}"
        )
    }
}

/// Where the visitors of a URL go.
#[derive(Debug, Default)]
pub(super) struct Ways {
    /// Whether some arrive somewhere, or may.
    pub(super) arrives: bool,
    /// The redirects of those who do not: each leads into a circle.
    pub(super) round: Vec<Step>,
    /// The first place at which one of the routes that were asked about sent
    /// a visitor on.
    pub(super) met: Option<Met>,
}

impl At {
    fn read(url: &str) -> Option<Self> {
        let (scheme, rest) = url.split_once("://")?;
        let https = scheme.eq_ignore_ascii_case("https");
        if !https && !scheme.eq_ignore_ascii_case("http") {
            return None;
        }
        let (site, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
        let (host, port) = match site.rsplit_once(':') {
            // (A colon may be one of an IPv6 address.)
            Some((host, port)) if !port.ends_with(']') => (host, port.parse().ok()?),
            _ => (site, if https { 443 } else { 80 }),
        };
        let path = path.split(['?', '#']).next().unwrap_or_default();
        Some(Self {
            https,
            host: plain(host),
            port,
            path: if path.is_empty() { "/" } else { path }.to_owned(),
        })
    }
}

/// A host as the gateway compares it.
fn plain(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// What a listener does with a visitor.
enum Answer {
    /// It has no route for the host.
    Nothing,
    /// The visitor stays, or it cannot be said for certain.
    Ends,
    Sends(At, String),
}

/// Follows `url` through `doc`, on each listener that a visitor may come to.
/// `here`: a host that only a route for every host would take leads to this
/// server too, which is not known.
pub(super) fn follow(doc: &Value, url: &str, asked: impl Fn(&Value) -> bool, here: bool) -> Ways {
    let mut ways = Ways::default();
    let Some(first) = At::read(url) else {
        ways.arrives = true;
        return ways;
    };
    let mut endless = false;
    let mut seen = HashSet::from([first.clone()]);
    let mut next = vec![first];
    while let Some(at) = next.pop() {
        let known = is_known(doc, &at.host);
        let mut taken = false;
        for listener in listeners(doc, &at) {
            match answer(doc, listener, &at, known || here) {
                Answer::Nothing => {}
                Answer::Ends => {
                    taken = true;
                    ways.arrives = true;
                }
                Answer::Sends(to, route) => {
                    taken = true;
                    let its = list(doc, "routes").find(|r| r["id"] == route.as_str());
                    if ways.met.is_none() && its.is_some_and(&asked) {
                        let (host, route) = (at.host.clone(), route.clone());
                        ways.met = Some(Met { host, route });
                    }
                    let step = Step {
                        from: at.clone(),
                        to: to.clone(),
                        listener: listener.to_owned(),
                        route,
                        known,
                    };
                    if to.path.len() > LONGEST || seen.len() > MOST {
                        // It would go on like this.
                        if !endless {
                            ways.round = vec![step];
                        }
                        endless = true;
                        continue;
                    }
                    if !endless {
                        ways.round.push(step);
                    }
                    if seen.insert(to.clone()) {
                        next.push(to);
                    }
                }
            }
        }
        // Another server has it.
        ways.arrives |= !taken;
    }
    // What leads to a place that leads no further is no part of a circle.
    if !endless {
        loop {
            let from: HashSet<At> = ways.round.iter().map(|s| s.from.clone()).collect();
            let before = ways.round.len();
            ways.round.retain(|s| from.contains(&s.to));
            if ways.round.len() == before {
                break;
            }
        }
    }
    ways
}

/// Whether a route names `host`, or the names it is one of.
fn is_known(doc: &Value, host: &str) -> bool {
    list(doc, "routes")
        .flat_map(|r| strs(&r["hosts"]))
        .any(|h| h != "*" && covers(&plain(h), host))
}

/// The names of the listeners a visitor of `at` may come to. Where nothing
/// is on a usual port at all, the gateway is behind mapped ones (as in a
/// container), and its listeners get what comes to those. With one of the two
/// it is not: another server has the other.
fn listeners<'a>(doc: &'a Value, at: &At) -> Vec<&'a str> {
    let protocol = if at.https { "https" } else { "http" };
    let port = |l: &Value| address(l).map(|a| a.port());
    let named = |mapped: bool| {
        list(doc, "listeners")
            .filter(|l| l["protocol"] == protocol && (mapped || port(l) == Some(at.port)))
            .filter_map(|l| l["name"].as_str())
            .collect()
    };
    let usual = at.port == if at.https { 443 } else { 80 };
    let mut all = list(doc, "listeners").filter(|l| l["protocol"] != "udp");
    named(usual && !all.any(|l| matches!(port(l), Some(80 | 443))))
}

/// What the route that takes `at` on a listener does.
/// `here`: the host leads to this server. A route for every host does not say
/// that.
fn answer(doc: &Value, listener: &str, at: &At, here: bool) -> Answer {
    let routes = || {
        let on = |r: &&Value| strs(&r["listeners"]).any(|l| l == listener);
        list(doc, "routes").filter(on)
    };
    let of = |fits: &dyn Fn(&str) -> bool| -> Vec<&Value> {
        routes()
            .filter(|r| strs(&r["hosts"]).any(|h| fits(&plain(h))))
            .collect()
    };
    let by_name = of(&|h| h == at.host);
    let by_wildcard = of(&|h| h != at.host && h != "*" && covers(h, &at.host));
    let mut by_any = of(&|h| h == "*");
    if !here {
        return if by_any.is_empty() {
            Answer::Nothing
        } else {
            Answer::Ends
        };
    }
    // One of another tenant may be kept from this host.
    let owner = by_name.first().or(by_wildcard.first());
    if let Some(owner) = owner {
        by_any.retain(|r| r["tenant"] == owner["tenant"]);
    }
    let mut there = false;
    for mut routes in [by_name, by_wildcard, by_any] {
        there |= !routes.is_empty();
        routes.sort_by(|a, b| {
            (rank(b).cmp(&rank(a))).then_with(|| a["id"].as_str().cmp(&b["id"].as_str()))
        });
        for r in routes {
            match takes(r, &at.path) {
                Some(false) => {}
                None => return Answer::Ends,
                Some(true) => {
                    let id = r["id"].as_str().unwrap_or_default();
                    return leads(r, at).map_or(Answer::Ends, |to| Answer::Sends(to, id.into()));
                }
            }
        }
    }
    if there { Answer::Ends } else { Answer::Nothing }
}

/// The expression a route looks for in the path, if it is one.
fn expression(route: &Value) -> Option<PathRegex> {
    PathRegex::new(route["path_regex"].as_str()?).ok()
}

/// The gateway's order among the routes for one host: the greatest is asked
/// first.
fn rank(r: &Value) -> impl Ord + use<> {
    let count = |key: &str| r[key].as_array().map_or(0, Vec::len);
    let begins = expression(r).map_or(0, |x| x.closeness());
    (
        r["priority"].as_i64().unwrap_or(0),
        r["path_exact"] == true,
        prefix(r).len().max(begins),
        r["path_regex"].as_str().map_or(0, str::len),
        count("methods") > 0,
        count("headers"),
        count("query"),
    )
}

fn prefix(route: &Value) -> &str {
    route["path_prefix"].as_str().unwrap_or("/")
}

/// Whether a route takes a visitor of `path`; `None` where that depends on
/// more than the address.
fn takes(route: &Value, path: &str) -> Option<bool> {
    let whole = prefix(route);
    let fits = whole == "/" && route["path_exact"] != true
        || path == whole
        || route["path_exact"] != true
            && path
                .strip_prefix(whole)
                .is_some_and(|rest| rest.starts_with('/'));
    // The gateway reads what is escaped, doubled or a script's before it
    // compares.
    let odd = ["%", "//", "/.", ".php/"].iter().any(|s| path.contains(s));
    if odd && (whole != "/" || route["path_exact"] == true) {
        return None;
    }
    let mut methods = strs(&route["methods"]).peekable();
    if !fits || methods.peek().is_some() && !methods.any(|m| m == "GET") {
        return Some(false);
    }
    if ["headers", "query"].iter().any(|k| is_set(k, &route[*k])) {
        return None;
    }
    if route["path_regex"].is_string() {
        let found = expression(route)?.is_match(path);
        return (!found && !odd).then_some(false);
    }
    Some(true)
}

/// Where a route sends a visitor of `at`, if it is certain that it does.
fn leads(route: &Value, at: &At) -> Option<At> {
    let action = &route["action"];
    if action["type"] == "redirect_https" {
        return Some(At {
            https: true,
            port: 443,
            ..at.clone()
        });
    }
    if let Some((to, _)) = topology::away(route) {
        let mut next = At::read(&to.replace(REQUESTED_HOST, &at.host))?;
        let change = &route["middlewares"]["redirect"]["path"];
        next.path = match change["type"].as_str() {
            None => at.path.clone(),
            Some("replace") => change["path"].as_str()?.to_owned(),
            Some("replace_prefix") => {
                let rest = at.path.strip_prefix(prefix(route).trim_end_matches('/'))?;
                let with = change["with"].as_str()?;
                match rest.trim_start_matches('/') {
                    "" => with.to_owned(),
                    rest => format!("{}/{rest}", with.trim_end_matches('/')),
                }
            }
            Some(_) => return None,
        };
        return Some(next);
    }
    // (Its `redirect` is for some paths only.)
    if route["middlewares"]["redirect"]["path"]["type"] == "replace_regex" {
        return None;
    }
    (action["type"] == "redirect").then(|| At::read(action["to"].as_str()?))?
}
