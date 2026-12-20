//! Country filtering: the test MMDB writer against the real reader, then
//! `countries` through a running gateway with client addresses set by a
//! trusted proxy header.
#![cfg(feature = "geoip")]

mod common;

use bytes::Bytes;
use common::mmdb::{Builder, Layout};
use common::*;
use http::{Method, StatusCode};
use ployrix_gateway::Gateway;
use ployrix_gateway::geoip::GeoDb;
use serde_json::json;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

fn nets(b: Builder) -> Builder {
    b.network("192.0.2.0/24", "IT")
        .network("198.51.100.0/24", "TR")
        .network("203.0.113.0/24", "IN")
        .network("8.8.8.0/24", "US")
        // A more specific range inside a broader one.
        .network("198.18.0.0/15", "DE")
        .network("198.19.7.0/24", "FR")
}

fn database() -> Vec<u8> {
    nets(Builder::v6())
        .network("2001:db8:1::/48", "IT")
        .network("2001:db8:2::/48", "IN")
        .build()
}

fn read(bytes: &[u8], ip: &str) -> Option<String> {
    let db = GeoDb::from_bytes(bytes.to_vec()).expect("valid database");
    db.country(ip.parse().expect("ip"))
        .map(|c| String::from_utf8(c.to_vec()).expect("ascii"))
}

#[test]
fn the_test_writer_builds_what_the_reader_reads() {
    // Straight through the maxminddb crate.
    for (builder, v6, size) in [
        (nets(Builder::v4()), false, 24),
        (
            nets(Builder::v6()).network("2001:db8:1::/48", "IT"),
            true,
            24,
        ),
        (nets(Builder::v6().record_size(28)), false, 28),
        (nets(Builder::v4().record_size(32)), false, 32),
    ] {
        let bytes = builder.build();
        let reader = maxminddb::Reader::from_source(bytes).expect("reads");
        reader.verify().expect("a valid database");
        let want = [
            ("192.0.2.9", Some("IT")),
            ("198.51.100.255", Some("TR")),
            ("203.0.113.1", Some("IN")),
            ("198.18.0.1", Some("DE")),
            ("198.19.7.200", Some("FR")),
            ("198.19.8.1", Some("DE")),
            ("10.0.0.1", None),
            ("127.0.0.1", None),
        ];
        for (ip, code) in want {
            let found = reader.lookup(ip.parse().expect("ip")).expect("lookup");
            let got: Option<&str> = found
                .decode_path(&maxminddb::path!["country", "iso_code"])
                .expect("decode");
            assert_eq!(got, code, "{ip} (v6 {v6}, size {size})");
        }
        if v6 {
            let found = reader
                .lookup("2001:db8:1::7".parse().expect("ip"))
                .expect("lookup");
            let got: Option<&str> = found
                .decode_path(&maxminddb::path!["country", "iso_code"])
                .expect("decode");
            assert_eq!(got, Some("IT"));
        }
    }
}

#[test]
fn all_database_layouts_give_the_country() {
    for layout in [Layout::Country, Layout::Registered, Layout::TopLevel] {
        let bytes = nets(Builder::v6().layout(layout)).build();
        assert_eq!(read(&bytes, "192.0.2.1").as_deref(), Some("IT"));
        assert_eq!(read(&bytes, "::ffff:192.0.2.1").as_deref(), Some("IT"));
        assert_eq!(read(&bytes, "10.0.0.1"), None);
    }
    // An IPv4-only database answers IPv6 clients with "unknown".
    let v4 = nets(Builder::v4()).build();
    assert_eq!(read(&v4, "2001:db8::1"), None);
    // Records without a country are unknown, and such a database is not
    // accepted at all.
    let none = nets(Builder::v4().layout(Layout::NoCountry)).build();
    let err = GeoDb::from_bytes(none).expect_err("no country records");
    assert!(err.contains("no country records"), "{err}");
    let err = GeoDb::from_bytes(Builder::v4().build()).expect_err("empty database");
    assert!(err.contains("no country records"), "{err}");
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> String {
    let p = dir.join(name);
    std::fs::write(&p, bytes).expect("write");
    p.display().to_string()
}

fn doc(up: &Upstream, db: Option<&str>) -> serde_json::Value {
    let route = |id: &str, host: &str, countries: serde_json::Value| {
        json!({"id": id, "tenant": "t", "listeners": ["web"], "hosts": [host],
               "middlewares": {"countries": countries},
               "action": {"type": "forward", "upstream": "u"}})
    };
    let mut d = json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http",
                       "trusted_proxies": ["127.0.0.1"]}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": up.addr.to_string()}]}],
        "routes": [
            route("only-it-tr", "ittr.test", json!({"allow": ["IT", "TR"], "deny": ["IN"]})),
            route("not-in", "notin.test", json!({"deny": ["IN"]})),
            route("allow-unknown", "lax.test", json!({"allow": ["IT"], "unknown": "allow"})),
            route("deny-unknown", "strict.test", json!({"deny": ["IN"], "unknown": "deny"})),
            {"id": "open", "tenant": "t", "listeners": ["web"], "hosts": ["open.test"],
             "action": {"type": "forward", "upstream": "u"}}
        ]
    });
    if let Some(db) = db {
        d["geoip"] = json!({"database": db});
    }
    d
}

async fn status_for(c: &HttpClient, host: &str, client: &str) -> StatusCode {
    c.send(
        host,
        Method::GET,
        "/",
        Bytes::new(),
        &[("x-forwarded-for", client)],
    )
    .await
    .0
}

async fn start(dir: &Path) -> (Arc<Gateway>, HttpClient, Upstream) {
    let up = upstream("app").await;
    let db = write(dir, "country.mmdb", &database());
    let gw = Gateway::new(None);
    gw.apply(config(doc(&up, Some(&db))))
        .await
        .expect("applies");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    (gw, c, up)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allowed_countries_pass_and_blocked_ones_get_403() {
    let dir = TempDir::new("geoip-matrix");
    let (_gw, c, up) = start(dir.path()).await;
    let ok = StatusCode::OK;
    let no = StatusCode::FORBIDDEN;
    // allow IT, TR; deny IN; others (US, DE) are not allowed.
    for (client, want) in [
        ("192.0.2.10", ok),
        ("198.51.100.20", ok),
        ("203.0.113.30", no),
        ("8.8.8.8", no),
        ("198.18.4.4", no),
        ("2001:db8:1::99", ok),
        ("2001:db8:2::99", no),
    ] {
        assert_eq!(status_for(&c, "ittr.test", client).await, want, "{client}");
    }
    // Deny-only: everyone but IN, and unknown addresses (default allow).
    for (client, want) in [
        ("192.0.2.10", ok),
        ("8.8.8.8", ok),
        ("203.0.113.30", no),
        ("10.1.2.3", ok),
        ("2001:db8:2::1", no),
        ("2001:db8:9::1", ok),
    ] {
        assert_eq!(status_for(&c, "notin.test", client).await, want, "{client}");
    }
    // A route without the filter is untouched.
    assert_eq!(status_for(&c, "open.test", "203.0.113.30").await, ok);
    // Blocked requests never reach the upstream.
    let before = up.hits.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(status_for(&c, "ittr.test", "203.0.113.31").await, no);
    assert_eq!(up.hits.load(std::sync::atomic::Ordering::SeqCst), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_addresses_follow_the_unknown_setting() {
    let dir = TempDir::new("geoip-unknown");
    let (_gw, c, _up) = start(dir.path()).await;
    // Private, loopback, unlisted public and IPv4-mapped private clients.
    for client in [
        "10.0.0.5",
        "192.168.1.1",
        "127.0.0.1",
        "::1",
        "1.1.1.1",
        "::ffff:10.0.0.5",
    ] {
        // `allow` set: unknown is denied by default ...
        assert_eq!(
            status_for(&c, "ittr.test", client).await,
            StatusCode::FORBIDDEN,
            "{client}"
        );
        // ... unless the route says allow.
        assert_eq!(
            status_for(&c, "lax.test", client).await,
            StatusCode::OK,
            "{client}"
        );
        // Deny-only with `unknown: deny`.
        assert_eq!(
            status_for(&c, "strict.test", client).await,
            StatusCode::FORBIDDEN,
            "{client}"
        );
    }
    // A malformed forwarded value falls back to the peer (loopback: unknown).
    assert_eq!(
        status_for(&c, "ittr.test", "not-an-ip").await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forwarded_addresses_count_only_from_trusted_proxies() {
    let dir = TempDir::new("geoip-trust");
    let up = upstream("app").await;
    let db = write(dir.path(), "country.mmdb", &database());
    let mut d = doc(&up, Some(&db));
    d["listeners"][0]["trusted_proxies"] = json!([]);
    let gw = Gateway::new(None);
    gw.apply(config(d)).await.expect("applies");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    // Claiming to be in Italy does nothing: the peer is loopback (unknown).
    assert_eq!(
        status_for(&c, "ittr.test", "192.0.2.10").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status_for(&c, "lax.test", "203.0.113.1").await,
        StatusCode::OK
    );
    // Right-to-left: an untrusted last hop hides what is left of it.
    let (gw2, c2, _up2) = start(dir.path()).await;
    let _keep = &gw2;
    let (code, _, _) = c2
        .send(
            "ittr.test",
            Method::GET,
            "/",
            Bytes::new(),
            &[("x-forwarded-for", "192.0.2.10, 203.0.113.9")],
        )
        .await;
    assert_eq!(
        code,
        StatusCode::FORBIDDEN,
        "the nearest untrusted hop is the client"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_uses_the_error_page_and_is_counted() {
    let dir = TempDir::new("geoip-page");
    let (gw, c, _up) = start(dir.path()).await;
    let (code, body, h) = c
        .send(
            "ittr.test",
            Method::GET,
            "/",
            Bytes::new(),
            &[
                ("x-forwarded-for", "203.0.113.30"),
                ("accept", "text/html,*/*;q=0.8"),
            ],
        )
        .await;
    assert_eq!(code, StatusCode::FORBIDDEN);
    assert_eq!(h["content-type"], "text/html; charset=utf-8");
    assert!(body.contains("https://ployrix.com"), "branded page: {body}");
    let (_, body, h) = c
        .send(
            "ittr.test",
            Method::GET,
            "/",
            Bytes::new(),
            &[
                ("x-forwarded-for", "203.0.113.30"),
                ("accept", "application/json"),
            ],
        )
        .await;
    assert_eq!(h["content-type"], "application/json");
    assert!(body.contains("403"), "{body}");

    assert_eq!(
        status_for(&c, "ittr.test", "8.8.8.8").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status_for(&c, "ittr.test", "10.0.0.1").await,
        StatusCode::FORBIDDEN
    );
    let m = gw.metrics().encode();
    for line in [
        "gateway_country_blocked_requests_total{route=\"only-it-tr\",country=\"IN\"} 2",
        "gateway_country_blocked_requests_total{route=\"only-it-tr\",country=\"US\"} 1",
        "gateway_country_blocked_requests_total{route=\"only-it-tr\",country=\"unknown\"} 1",
    ] {
        assert!(m.contains(line), "{line}\n{m}");
    }
    // Allowed requests are not counted.
    assert_eq!(
        status_for(&c, "ittr.test", "192.0.2.1").await,
        StatusCode::OK
    );
    assert!(!m.contains("country=\"IT\""));
    // Branding off gives the neutral page.
    let mut d = doc(&upstream("x").await, None);
    d["geoip"] = json!({"database": dir.path().join("country.mmdb").display().to_string()});
    d["error_pages"] = json!({"branding": false});
    // (the upstream address differs, which is fine: it is only a target)
    gw.apply(config(d)).await.expect("applies");
    let (_, body, _) = c
        .send(
            "ittr.test",
            Method::GET,
            "/",
            Bytes::new(),
            &[("x-forwarded-for", "203.0.113.30"), ("accept", "text/html")],
        )
        .await;
    assert!(!body.contains("ployrix.com"), "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reload_reads_the_database_again() {
    let dir = TempDir::new("geoip-reload");
    let (gw, c, up) = start(dir.path()).await;
    assert_eq!(
        status_for(&c, "ittr.test", "192.0.2.10").await,
        StatusCode::OK
    );
    // The file now says 192.0.2.0/24 is India, and 10.0.0.0/8 Italy.
    let swapped = Builder::v6()
        .network("192.0.2.0/24", "IN")
        .network("10.0.0.0/8", "IT")
        .build();
    let db = write(dir.path(), "country.mmdb", &swapped);
    // Until an apply, the old data is live.
    assert_eq!(
        status_for(&c, "ittr.test", "192.0.2.10").await,
        StatusCode::OK
    );
    gw.apply(config(doc(&up, Some(&db))))
        .await
        .expect("applies");
    assert_eq!(
        status_for(&c, "ittr.test", "192.0.2.10").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status_for(&c, "ittr.test", "10.9.9.9").await,
        StatusCode::OK
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_database_refuses_the_apply_and_the_old_one_stays() {
    let dir = TempDir::new("geoip-bad");
    let (gw, c, up) = start(dir.path()).await;
    let bad = [
        (
            "garbage.mmdb",
            b"definitely not a database".to_vec(),
            "not a readable MaxMind DB",
        ),
        ("empty.mmdb", Vec::new(), "not a readable MaxMind DB"),
        (
            "nocountry.mmdb",
            nets(Builder::v6().layout(Layout::NoCountry)).build(),
            "no country records",
        ),
        (
            "truncated.mmdb",
            {
                let mut b = database();
                b.truncate(b.len() / 2);
                b
            },
            "MaxMind DB",
        ),
    ];
    for (name, bytes, expect) in bad {
        let db = write(dir.path(), name, &bytes);
        let err = gw
            .apply(config(doc(&up, Some(&db))))
            .await
            .expect_err("refused")
            .to_string();
        assert!(
            err.contains("geoip.database") && err.contains(expect),
            "{name}: {err}"
        );
    }
    let missing = dir.path().join("missing.mmdb").display().to_string();
    let err = gw
        .apply(config(doc(&up, Some(&missing))))
        .await
        .expect_err("refused")
        .to_string();
    assert!(err.contains("cannot open"), "{err}");
    let err = gw
        .apply(config(doc(&up, Some(&dir.path().display().to_string()))))
        .await
        .expect_err("a directory")
        .to_string();
    assert!(err.contains("not a regular file"), "{err}");
    // `countries` without `geoip` is a validation error.
    let err = gw
        .apply(config(doc(&up, None)))
        .await
        .expect_err("refused")
        .to_string();
    assert!(err.contains("needs the top-level 'geoip'"), "{err}");

    assert_eq!(
        status_for(&c, "ittr.test", "192.0.2.10").await,
        StatusCode::OK
    );
    assert_eq!(
        status_for(&c, "ittr.test", "203.0.113.30").await,
        StatusCode::FORBIDDEN
    );
}

#[test]
fn only_ip_addresses_are_looked_up() {
    let bytes = database();
    let db = GeoDb::from_bytes(bytes).expect("valid");
    let ip: IpAddr = "192.0.2.1".parse().expect("ip");
    assert_eq!(db.country(ip), Some(*b"IT"));
}
