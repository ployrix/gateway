//! What the provider saw, for the management panel's container list and its
//! "route a domain to this container" flow: names, Compose project and
//! service, networks and addresses, TCP ports, whether the container opted
//! in with `ployrix.gateway.enable=true`, and the outcome for those that
//! did. Only containers within the provider's scope (`--docker-constraint`
//! labels and `--docker-network`): what the operator told it to look at.
//! Never environment variables, commands, mounts or other labels
//! (labels often carry credentials); listing a container exposes nothing.

use super::labels::{Container, PREFIX};
use super::merge::{Report, Settings, State};
use serde::Serialize;
use std::collections::BTreeMap;

/// Containers listed at most (the provider reads at most 10 000).
pub const MAX_LISTED: usize = 2_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Seen {
    pub name: String,
    /// The first 12 hex digits.
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compose_project: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compose_service: Option<String>,
    /// Network name -> the container's address on it (absent: none yet).
    pub networks: BTreeMap<String, Option<String>>,
    /// Exposed TCP ports.
    pub ports: Vec<u16>,
    /// `ployrix.gateway.enable=true`: the labels route it.
    pub opted_in: bool,
    /// For opted-in containers: `routed` or `refused`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<State>,
}

/// Whether `c` carries the labels the provider was told to look for.
pub fn matches_constraints(c: &Container, s: &Settings) -> bool {
    s.constraints
        .iter()
        .all(|(k, v)| c.labels.get(k).is_some_and(|x| x == v))
}

/// Whether the provider looks at `c` at all (its constraints and network).
pub fn in_scope(c: &Container, s: &Settings) -> bool {
    matches_constraints(c, s)
        && s.network
            .as_ref()
            .is_none_or(|n| c.networks.contains_key(n))
}

/// Whether `c` opted in with `ployrix.gateway.enable=true`.
pub fn opted_in(c: &Container) -> bool {
    c.labels.get(&format!("{PREFIX}enable")).map(String::as_str) == Some("true")
}

/// One entry per container in scope, by name; at most [`MAX_LISTED`].
pub fn inventory(containers: &[Container], reports: &[Report], s: &Settings) -> Vec<Seen> {
    let outcome: BTreeMap<&str, &State> =
        reports.iter().map(|r| (r.id.as_str(), &r.state)).collect();
    let label = |c: &Container, k: &str| c.labels.get(k).map(|v| clip(v, 128));
    let mut out: Vec<Seen> = containers
        .iter()
        .filter(|c| in_scope(c, s))
        .take(MAX_LISTED)
        .map(|c| Seen {
            name: clip(&c.name, 256),
            id: c.short_id().to_owned(),
            compose_project: label(c, "com.docker.compose.project"),
            compose_service: label(c, "com.docker.compose.service"),
            networks: c
                .networks
                .iter()
                .take(32)
                .map(|(n, ip)| (clip(n, 128), ip.map(|ip| ip.to_string())))
                .collect(),
            ports: c.ports.iter().copied().take(64).collect(),
            opted_in: opted_in(c),
            state: outcome.get(c.short_id()).map(|s| (*s).clone()),
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
    out
}

/// At most `max` bytes, cut at a character boundary.
fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_names_networks_ports_and_the_opt_in_are_listed() {
        let mut labels = BTreeMap::new();
        labels.insert("com.docker.compose.project".into(), "shop".into());
        labels.insert("com.docker.compose.service".into(), "web".into());
        labels.insert("ployrix.gateway.enable".into(), "true".into());
        labels.insert(
            "ployrix.gateway.basic_auth".into(),
            "admin:$2y$secret".into(),
        );
        labels.insert("com.example.api_key".into(), "sk-live-123".into());
        let a = Container {
            id: "abcdef0123456789".into(),
            name: "shop-web-1".into(),
            labels,
            networks: [("shop_default".to_owned(), "172.18.0.3".parse().ok())].into(),
            ports: vec![80, 443],
            ..Container::default()
        };
        let b = Container {
            id: "0123456789abcdef".into(),
            name: "db".into(),
            ..Container::default()
        };
        let reports = vec![Report {
            container: "shop-web-1".into(),
            id: "abcdef012345".into(),
            state: State::Routed,
            hosts: vec!["shop.example".into()],
            target: Some("172.18.0.3:80".into()),
            reason: None,
        }];
        let mut s = settings();
        let list = inventory(&[a.clone(), b.clone()], &reports, &s);
        assert_eq!(list[0].name, "db", "sorted by name");
        assert!(!list[0].opted_in);
        assert_eq!(list[0].state, None);
        let web = &list[1];
        assert_eq!(web.compose_project.as_deref(), Some("shop"));
        assert_eq!(web.networks["shop_default"].as_deref(), Some("172.18.0.3"));
        assert!(web.opted_in);
        assert_eq!(web.state, Some(State::Routed));
        let json = serde_json::to_string(&list).unwrap();
        assert!(
            !json.contains("secret") && !json.contains("sk-live"),
            "{json}"
        );
        assert!(!json.contains("basic_auth"), "{json}");
        // The provider's scope applies.
        s.constraints = vec![("com.docker.compose.project".into(), "shop".into())];
        let names: Vec<_> = inventory(&[a.clone(), b.clone()], &reports, &s)
            .into_iter()
            .map(|x| x.name)
            .collect();
        assert_eq!(names, ["shop-web-1"]);
        s.constraints.clear();
        s.network = Some("other".into());
        assert!(inventory(&[a, b], &reports, &s).is_empty());
    }

    fn settings() -> Settings {
        Settings {
            network: None,
            constraints: Vec::new(),
            bind: "0.0.0.0".parse().unwrap(),
            acme_directory: String::new(),
            acme_email: None,
            acme_ca_bundle: None,
            state_dir: "/tmp".into(),
            allow_hosts: Vec::new(),
        }
    }

    #[test]
    fn long_names_are_cut_on_a_character_boundary() {
        assert_eq!(clip("ééé", 3), "é");
        assert_eq!(clip("abc", 3), "abc");
    }
}
