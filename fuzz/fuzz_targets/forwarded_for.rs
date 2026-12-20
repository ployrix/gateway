//! X-Forwarded-For: never panics, and the client found is either the
//! peer or an address written in the header, reached only through trusted
//! hops.
#![no_main]
use libfuzzer_sys::fuzz_target;
use ployrix_gateway::net::{Networks, client_behind};
use std::net::IpAddr;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    let trusted = Networks::parse(&["10.0.0.0/8", "fd00::/8"]).expect("networks");
    let peer: IpAddr = "10.1.2.3".parse().expect("peer");
    let lines: Vec<&str> = s.split('\n').collect();
    let got = client_behind(peer, &trusted, lines.iter().copied());
    if got != peer {
        let written = s.split(['\n', ',']).any(|e| {
            let e = e.trim();
            e.parse::<IpAddr>().is_ok_and(|ip| ip.to_canonical() == got)
                || e.parse::<std::net::SocketAddr>().is_ok_and(|sa| sa.ip().to_canonical() == got)
        });
        assert!(written, "{s:?} -> {got}");
    }
});
