//! Docker label provider: the container list parser and the label reader
//! never panic, and whatever labels the containers carry, the document the
//! provider builds is always one the gateway accepts (bad containers are
//! refused, never passed through).
#![no_main]
use libfuzzer_sys::fuzz_target;
use ployrix_gateway::docker::{client, labels::Container, merge};
use std::collections::BTreeMap;

fuzz_target!(|data: &[u8]| {
    let _ = client::parse_containers(data);
    // Swarm services and networks, split at the first NUL.
    if let Some(i) = data.iter().position(|b| *b == 0) {
        let _ = client::parse_services(&data[..i], &data[i + 1..]);
    }
    let Ok(s) = std::str::from_utf8(data) else { return };
    // Containers separated by blank lines; one `key=value` label per line.
    let containers: Vec<Container> = s
        .split("\n\n")
        .take(8)
        .enumerate()
        .map(|(i, block)| {
            let labels: BTreeMap<String, String> = block
                .lines()
                .filter_map(|l| l.split_once('='))
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect();
            Container {
                id: format!("{i:064x}"),
                name: format!("c{i}"),
                created: i as i64,
                labels,
                networks: [("web".to_owned(), Some([172, 20, 0, 2 + i as u8].into()))].into(),
                ports: vec![80],
                group: None,
                // Some of them Swarm services without a virtual address.
                dnsrr: i % 4 == 3,
            }
        })
        .collect();
    let settings = merge::Settings {
        network: None,
        constraints: Vec::new(),
        bind: [0, 0, 0, 0].into(),
        acme_directory: "https://acme.invalid/directory".into(),
        acme_email: None,
        acme_ca_bundle: None,
        state_dir: "/state".into(),
        allow_hosts: Vec::new(),
    };
    let (doc, reports) = merge::build(&serde_json::json!({}), &containers, &settings);
    if let Err(e) = ployrix_gateway_config::GatewayConfig::from_json(doc.to_string().as_bytes()) {
        panic!("built an invalid document: {e}\n{doc}");
    }
    assert!(reports.len() <= containers.len());
});
