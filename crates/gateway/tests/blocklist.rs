//! `blocklist` and `middlewares.asn` through a running gateway, with the
//! client's address set by a trusted proxy header.
mod common;

use bytes::Bytes;
use common::*;
use http::{Method, StatusCode};
use ployrix_gateway::Gateway;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

fn doc(up: &Upstream, top: Value, middlewares: Value) -> Value {
    let mut d = json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http",
                       "trusted_proxies": ["127.0.0.1"]}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.addr.to_string()}]}],
        "routes": [{"id": "r", "tenant": "t", "listeners": ["web"], "hosts": ["a.test"],
                    "middlewares": middlewares,
                    "action": {"type": "forward", "upstream": "u"}}]
    });
    for (k, v) in top.as_object().expect("an object") {
        d[k] = v.clone();
    }
    d
}

async fn code(c: &HttpClient, ip: &str) -> StatusCode {
    c.send(
        "a.test",
        Method::GET,
        "/",
        Bytes::new(),
        &[("x-forwarded-for", ip)],
    )
    .await
    .0
}

async fn client(gw: &Arc<Gateway>) -> HttpClient {
    HttpClient::new(gw.listener_addr("web").await.expect("address"))
}

/// Own addresses and a file's are refused on every route, exceptions are
/// not, and a changed file counts without a new document.
#[tokio::test]
async fn listed_clients_are_refused_and_a_changed_file_is_read_again() {
    let dir = TempDir::new("blocklist");
    let file = dir.path().join("bad.txt");
    std::fs::write(&file, "# ours\n198.51.100.0/24\n").expect("write");
    let up = upstream("a").await;
    let gw = Gateway::new(None);
    let list = json!({"blocklist": {
        "sources": [file.display().to_string()],
        "addresses": ["203.0.113.0/24", "2001:db8::/32"],
        "except": ["203.0.113.7", "198.51.100.7"],
    }});
    gw.apply(config(doc(&up, list.clone(), json!({}))))
        .await
        .expect("applies");
    let c = client(&gw).await;
    for (ip, want) in [
        ("203.0.113.9", 403),
        ("2001:db8::1", 403),
        ("198.51.100.9", 403),
        ("::ffff:198.51.100.9", 403),
        ("203.0.113.7", 200),
        ("198.51.100.7", 200),
        ("192.0.2.1", 200),
    ] {
        assert_eq!(code(&c, ip).await.as_u16(), want, "{ip}");
    }
    let s = &gw.blocklist()[0];
    assert_eq!((s.entries, s.error.as_deref()), (1, None));
    let m = gw.metrics().encode();
    assert!(
        m.contains("blocklist_refused_total{list=\"addresses\"} 2"),
        "{m}"
    );

    // A file that turns into something else keeps what it had, and the
    // status says so; then a good one is taken.
    std::fs::write(&file, "<html>\nnot a list\n").expect("write");
    let wait = |done: fn(&ployrix_gateway::blocklist::Status) -> bool| {
        let gw = gw.clone();
        async move {
            for _ in 0..300 {
                if done(&gw.blocklist()[0]) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            panic!("{:?}", gw.blocklist());
        }
    };
    wait(|s| s.error.is_some()).await;
    assert_eq!(code(&c, "198.51.100.9").await, StatusCode::FORBIDDEN);
    std::fs::write(&file, "192.0.2.0/24\n192.88.99.1\n").expect("write");
    wait(|s| s.entries == 2 && s.error.is_none()).await;
    assert_eq!(code(&c, "198.51.100.9").await, StatusCode::OK);
    assert_eq!(code(&c, "192.0.2.1").await, StatusCode::FORBIDDEN);

    // Gone from the document, gone from the requests.
    gw.apply(config(doc(&up, json!({}), json!({}))))
        .await
        .expect("applies");
    assert_eq!(code(&c, "203.0.113.9").await, StatusCode::OK);
    assert!(gw.blocklist().is_empty());
}

#[tokio::test]
async fn a_list_that_cannot_be_read_refuses_the_document() {
    let up = upstream("a").await;
    let gw = Gateway::new(None);
    let missing = json!({"blocklist": {"sources": ["/nowhere/bad.txt"]}});
    let err = gw
        .apply(config(doc(&up, missing, json!({}))))
        .await
        .expect_err("refused")
        .to_string();
    assert!(err.contains("blocklist.sources[0]"), "{err}");
}

/// A TCP route has no answer to give: the connection is closed before a
/// byte reaches the application.
#[tokio::test]
async fn a_listed_client_gets_no_tcp_route() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let up = upstream("a").await;
    let gw = Gateway::new(None);
    let of = |list: &str| {
        config(json!({
            "version": 1,
            "blocklist": {"addresses": [list]},
            "listeners": [{"name": "raw", "address": "127.0.0.1:0", "protocol": "tcp"}],
            "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.addr.to_string()}]}],
            "tcp_routes": [{"id": "r", "tenant": "t", "listeners": ["raw"], "upstream": "u"}]
        }))
    };
    for (list, served) in [("127.0.0.0/8", false), ("203.0.113.0/24", true)] {
        gw.apply(of(list)).await.expect("applies");
        let addr = gw.listener_addr("raw").await.expect("address");
        let mut s = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connects");
        let _ = s
            .write_all(b"GET / HTTP/1.1\r\nhost: a.test\r\nconnection: close\r\n\r\n")
            .await;
        let mut got = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut got))
            .await
            .expect("the connection ends");
        assert_eq!(!got.is_empty(), served, "{list}");
    }
}

#[cfg(feature = "geoip")]
mod networks {
    use super::*;
    use common::mmdb::{Builder, Layout};
    use ployrix_gateway::geoip::AsnDb;

    fn nets(b: Builder) -> Vec<u8> {
        b.network("192.0.2.0/24", "64496")
            .network("198.51.100.0/24", "64497")
            .network("203.0.113.0/24", "4200000001")
            .network("2001:db8:1::/48", "64496")
            .build()
    }

    #[test]
    fn both_ways_to_write_a_number_are_read() {
        for layout in [Layout::Asn, Layout::AsnText] {
            let db = AsnDb::from_bytes(nets(Builder::v6().layout(layout))).expect("reads");
            for (ip, want) in [
                ("192.0.2.9", Some(64_496)),
                ("::ffff:198.51.100.1", Some(64_497)),
                ("203.0.113.1", Some(4_200_000_001)),
                ("2001:db8:1::7", Some(64_496)),
                ("10.0.0.1", None),
            ] {
                assert_eq!(db.asn(ip.parse().expect("ip")), want, "{layout:?} {ip}");
            }
        }
        let countries = Builder::v4().network("192.0.2.0/24", "IT").build();
        let err = AsnDb::from_bytes(countries).expect_err("no numbers");
        assert!(err.contains("no AS numbers"), "{err}");
    }

    #[tokio::test]
    async fn clients_are_refused_by_the_operator_of_their_network() {
        let dir = TempDir::new("asn");
        let path = dir.path().join("asn.mmdb");
        std::fs::write(&path, nets(Builder::v6().layout(Layout::Asn))).expect("write");
        let db = json!({"asn_database": path.display().to_string()});
        let up = upstream("a").await;
        let gw = Gateway::new(None);
        // (top level, route, then the answers for AS 64496, 64497 and none)
        for (list, rule, want) in [
            (
                json!(null),
                json!({"asn": {"deny": [64496]}}),
                [403, 200, 200],
            ),
            (
                json!(null),
                json!({"asn": {"allow": [64496]}}),
                [200, 403, 403],
            ),
            (
                json!(null),
                json!({"asn": {"allow": [64496], "unknown": "allow"}}),
                [200, 403, 200],
            ),
            (json!({"asns": [64497]}), json!({}), [200, 403, 200]),
            (
                json!(null),
                json!({"asn": {"deny": [64496]}, "disabled": ["asn"]}),
                [200, 200, 200],
            ),
        ] {
            let mut top = json!({"geoip": db.clone()});
            if list.is_object() {
                top["blocklist"] = list.clone();
            }
            gw.apply(config(doc(&up, top, rule.clone())))
                .await
                .expect("applies");
            let c = client(&gw).await;
            let mut got = Vec::new();
            for ip in ["192.0.2.1", "198.51.100.1", "192.88.99.1"] {
                got.push(code(&c, ip).await.as_u16());
            }
            assert_eq!(got, want, "{list} {rule}");
        }
        let m = gw.metrics().encode();
        for want in [
            "asn=\"64496\"",
            "asn=\"other\"",
            "asn=\"unknown\"",
            "list=\"asns\"",
        ] {
            assert!(m.contains(want), "{want} in {m}");
        }
    }

    /// Behind a balancer that hides its clients every address is the
    /// balancer's: an allow rule would let all of them in.
    #[tokio::test]
    async fn an_allowed_network_is_refused_where_clients_are_unknown() {
        let dir = TempDir::new("asn-unknown");
        let path = dir.path().join("asn.mmdb");
        let own = Builder::v4()
            .layout(Layout::Asn)
            .network("127.0.0.0/8", "64496");
        std::fs::write(&path, own.build()).expect("write");
        let up = upstream("a").await;
        let gw = Gateway::new(None);
        for (unknown, want) in [(false, 200), (true, 403)] {
            let mut d = doc(
                &up,
                json!({"geoip": {"asn_database": path.display().to_string()}}),
                json!({"asn": {"allow": [64496]}}),
            );
            d["listeners"][0] = json!({"name": "web", "address": "127.0.0.1:0",
                "protocol": "http"});
            let mut d = config(d);
            d.listeners[0].client_address_unknown = unknown;
            gw.apply(d).await.expect("applies");
            let c = client(&gw).await;
            assert_eq!(code(&c, "192.0.2.1").await.as_u16(), want, "{unknown}");
        }
    }
}
