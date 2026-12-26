//! Images in a security-sensitive place of the documentation are pinned by
//! digest (G-SEC-07): the Docker socket proxy stands between the gateway
//! and a root-equivalent socket.

#[test]
fn the_socket_proxy_is_pinned_by_digest() {
    let doc = include_str!("../../../docs/DOCKER.md");
    let images: Vec<&str> = doc
        .lines()
        .filter_map(|l| l.trim().strip_prefix("image: "))
        .filter(|i| i.contains("docker-socket-proxy"))
        .collect();
    assert!(!images.is_empty(), "DOCKER.md shows the socket proxy");
    for image in images {
        let image = image.split_whitespace().next().unwrap_or_default();
        let (_, digest) = image
            .split_once("@sha256:")
            .unwrap_or_else(|| panic!("{image}: not pinned by digest"));
        let real = digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit());
        assert!(real, "{image}: not a sha256 digest");
    }
}

/// The first configuration somebody copies must work with any application.
/// Most have no `/health`, and while a health check does not pass the
/// gateway sends nothing: the first try would be a bare 503.
#[test]
fn the_first_configurations_ask_nothing_of_the_application() {
    let readme = include_str!("../../../README.md");
    let first = readme
        .split_once("Minimal `gateway.json`")
        .and_then(|(_, rest)| rest.split_once("```json\n"))
        .and_then(|(_, rest)| rest.split_once("```"))
        .map(|(json, _)| json)
        .expect("the README shows a minimal gateway.json");
    for (name, text) in [
        ("README.md", first),
        (
            "minimal.json",
            include_str!("../../../deploy/examples/minimal.json"),
        ),
        (
            "reverse-proxy.json",
            include_str!("../../../deploy/examples/reverse-proxy.json"),
        ),
    ] {
        let doc = ployrix_gateway_config::GatewayConfig::from_json(text.as_bytes())
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert!(!doc.upstreams.is_empty(), "{name}: no application");
        for u in &doc.upstreams {
            assert!(u.health_check.is_none(), "{name}: {} is checked", u.id);
        }
    }
}

/// In a container `127.0.0.1` is the container itself: with an example's
/// address as it is, the Compose file only answers 503. So the file names
/// the line to change and what to put there, and what it names works.
#[test]
fn the_compose_file_says_where_the_application_goes() {
    let compose = include_str!("../../../deploy/docker/compose.yaml");
    let example = compose
        .lines()
        .find_map(|l| l.trim().strip_prefix("- /etc/ployrix-gateway/"))
        .expect("an example is picked with --config");
    let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/examples");
    let text = std::fs::read(folder.join(example)).expect(example);
    let doc = ployrix_gateway_config::GatewayConfig::from_json(&text).expect(example);
    for target in doc.upstreams.iter().flat_map(|u| &u.targets) {
        let address = target.address.to_string();
        if !address.starts_with("127.") {
            continue;
        }
        for named in [&address, "<service>:<port>", "host.docker.internal:<port>"] {
            assert!(compose.contains(named), "{example}: {named} is not named");
        }
        // (Docker for Linux has the name only where it is asked for.)
        assert!(compose.contains("- host.docker.internal:host-gateway"));
    }
}

/// A gateway with a panel or an earlier site has the section `acme` already.
/// Whoever adds only what is not there yet gets a site that leads to HTTPS
/// and has no certificate, so the guide asks for its entry in every case.
#[test]
fn the_https_guide_asks_for_the_certificate_in_every_case() {
    for page in [
        include_str!("../../../website/src/content/docs/guides/https-lets-encrypt.md"),
        include_str!("../../../website/src/content/docs/tr/guides/https-lets-encrypt.md"),
    ] {
        let (_, step) = page.split_once("\n## 4. ").expect("step 4");
        let (step, _) = step.split_once("\n## 5. ").expect("step 5");
        let mut parts = step.lines().filter(|l| l.starts_with("- "));
        let entry = r#"`{"name": "site", "hosts": ["example.com", "www.example.com"]}`"#;
        assert!(
            page.contains(entry.trim_matches('`')),
            "it is the one of step 2"
        );
        let asked = parts.any(|l| l.contains(entry) && l.contains("`acme.certificates`"));
        assert!(asked, "{step}");
    }
}
