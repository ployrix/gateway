//! The DNS-01 propagation check against a local DNS server (UDP and TCP on
//! one port) that is both the resolver and the zone's nameserver.
#![cfg(feature = "dns-check")]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hickory_proto::op::{Message, MessageType};
use hickory_proto::rr::rdata::{A, CNAME, NS, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use ployrix_gateway::dns_check::{NoPlace, record_name, wait_visible};
use ployrix_gateway_config::PropagationCheck;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

const VALUE: &str = "c2VjcmV0LWRpZ2VzdA";

/// What the fake serves:
/// - `example.test.` has the nameserver `ns1.example.test.` (127.0.0.1);
/// - `_acme-challenge.slow.example.test.` holds the TXT record from its
///   third TXT question on;
/// - `_acme-challenge.cn.example.test.` is a CNAME to
///   `x.auth.example.test.`, which holds it;
/// - `_acme-challenge.big.example.test.` answers truncated over UDP and in
///   full over TCP;
/// - `_acme-challenge.led.example.test.` is a CNAME to `one.led.test.`,
///   that one to `end.led.test.`, which is none;
/// - every name in `wild.test.` is a CNAME to `end.led.test.`, and
///   `_acme-challenge.loop.test.` one to itself;
/// - anything else: no records.
struct Fake {
    slow_asked: AtomicUsize,
}

impl Fake {
    fn answer(&self, q: &Message, tcp: bool) -> Message {
        let mut m = q.clone();
        m.metadata.message_type = MessageType::Response;
        let Some(query) = q.queries.first() else {
            return m;
        };
        let name = query.name().clone();
        let n = |s: &str| Name::from_ascii(s).expect("test setup");
        let txt = || {
            RData::TXT(TXT::try_new(std::iter::once(VALUE.as_bytes().to_vec())).expect("short TXT"))
        };
        match (name.to_ascii().as_str(), query.query_type()) {
            ("example.test.", RecordType::NS) => {
                m.answers.push(Record::from_rdata(
                    name,
                    60,
                    RData::NS(NS(n("ns1.example.test."))),
                ));
                m.additionals.push(Record::from_rdata(
                    n("ns1.example.test."),
                    60,
                    RData::A(A(Ipv4Addr::LOCALHOST)),
                ));
            }
            ("_acme-challenge.slow.example.test.", RecordType::TXT) => {
                if self.slow_asked.fetch_add(1, Ordering::SeqCst) >= 2 {
                    m.answers.push(Record::from_rdata(name, 60, txt()));
                }
            }
            ("_acme-challenge.cn.example.test.", RecordType::TXT) => {
                m.answers.push(Record::from_rdata(
                    name,
                    60,
                    RData::CNAME(CNAME(n("x.auth.example.test."))),
                ));
            }
            // A nameserver with an IPv6 address nobody listens on.
            ("dual.test.", RecordType::NS) => {
                m.answers.push(Record::from_rdata(
                    name,
                    60,
                    RData::NS(NS(n("ns.dual.test."))),
                ));
                m.additionals.push(Record::from_rdata(
                    n("ns.dual.test."),
                    60,
                    RData::A(A(Ipv4Addr::LOCALHOST)),
                ));
                m.additionals.push(Record::from_rdata(
                    n("ns.dual.test."),
                    60,
                    RData::AAAA(hickory_proto::rr::rdata::AAAA(
                        std::net::Ipv6Addr::LOCALHOST,
                    )),
                ));
            }
            ("_acme-challenge.dual.test.", RecordType::TXT) => {
                m.answers.push(Record::from_rdata(name, 60, txt()));
            }
            ("x.auth.example.test.", RecordType::TXT) => {
                m.answers.push(Record::from_rdata(name, 60, txt()));
            }
            ("_acme-challenge.big.example.test.", RecordType::TXT) => {
                if tcp {
                    m.answers.push(Record::from_rdata(name, 60, txt()));
                } else {
                    m.metadata.truncation = true;
                }
            }
            // Names a CNAME may lead to that are in use: a host, one that a
            // wildcard makes, and one with a text of its own. The last has
            // what an earlier validation left.
            ("app.used.test.", RecordType::A) => {
                m.answers.push(Record::from_rdata(
                    name,
                    60,
                    RData::A(A(Ipv4Addr::LOCALHOST)),
                ));
            }
            ("mail.used.test.", RecordType::MX) => {
                let mx = hickory_proto::rr::rdata::MX::new(10, n("mx.used.test."));
                m.answers.push(Record::from_rdata(name, 60, RData::MX(mx)));
            }
            ("spf.used.test.", RecordType::TXT) => {
                let text = TXT::try_new(std::iter::once(b"v=spf1 -all".to_vec())).expect("text");
                m.answers
                    .push(Record::from_rdata(name, 60, RData::TXT(text)));
            }
            ("old.used.test.", RecordType::TXT) => {
                let value = "mZ8Yb0cJ3Yq0iX2tY0u7sQWm9f0h1k2l3m4n5o6p7-_";
                let text = TXT::try_new(std::iter::once(value.as_bytes().to_vec())).expect("text");
                m.answers
                    .push(Record::from_rdata(name, 60, RData::TXT(text)));
            }
            // `*.only.test` and `*.both.test` are wildcards, and in the second
            // zone `own.both.test` is there itself; `*.two.test` too, where
            // `sub.two.test` is there for its own wildcard, and nobody
            // answers for names beside `alone.refused.test`. `*.turns.test`
            // has another address for each name.
            (name_, RecordType::A) if name_.ends_with(".turns.test.") => {
                let last = u8::try_from(name_.len()).expect("short");
                let a = RData::A(A(Ipv4Addr::new(192, 0, 2, last)));
                m.answers.push(Record::from_rdata(name, 60, a));
            }
            ("sub.two.test.", RecordType::A) => {}
            (name_, RecordType::A) if name_.ends_with(".two.test.") => {
                let a = RData::A(A(Ipv4Addr::LOCALHOST));
                m.answers.push(Record::from_rdata(name, 60, a));
            }
            (name_, RecordType::A)
                if name_.ends_with(".refused.test.")
                    && !name_.ends_with(".alone.refused.test.") =>
            {
                m.metadata.response_code = hickory_proto::op::ResponseCode::Refused;
            }
            (name_, RecordType::A)
                if name_.ends_with(".only.test.")
                    || (name_.ends_with(".both.test.") && !name_.ends_with(".own.both.test.")) =>
            {
                let a = RData::A(A(Ipv4Addr::LOCALHOST));
                m.answers.push(Record::from_rdata(name, 60, a));
            }
            ("broken.used.test.", RecordType::AAAA) => {
                m.metadata.response_code = hickory_proto::op::ResponseCode::ServFail;
            }
            (from, RecordType::CNAME) => {
                let to = match from {
                    "_acme-challenge.led.example.test." => Some("one.led.test."),
                    "one.led.test." => Some("end.led.test."),
                    "_acme-challenge.loop.test." => Some("_acme-challenge.loop.test."),
                    "_acme-challenge.app.test." => Some("app.used.test."),
                    "_acme-challenge.mail.test." => Some("mail.used.test."),
                    "_acme-challenge.spf.test." => Some("spf.used.test."),
                    "_acme-challenge.old.test." => Some("old.used.test."),
                    "_acme-challenge.broken.test." => Some("broken.used.test."),
                    "_acme-challenge.made.test." => Some("_ACME-Challenge.app.used.test."),
                    "_acme-challenge.below.test." => Some("_acme-challenge.shop.only.test."),
                    "_acme-challenge.deep.test." => Some("_acme-challenge.a.shop.only.test."),
                    "_acme-challenge.turns.test." => Some("_acme-challenge.app.turns.test."),
                    "_acme-challenge.zone.test." => Some("_acme-challenge.only.test."),
                    "_acme-challenge.own.test." => Some("_acme-challenge.own.both.test."),
                    "_acme-challenge.sub.test." => Some("_acme-challenge.sub.two.test."),
                    "_acme-challenge.alone.test." => Some("_acme-challenge.alone.refused.test."),
                    _ if from.ends_with(".wild.test.") => Some("end.led.test."),
                    _ => None,
                };
                if let Some(to) = to {
                    m.answers
                        .push(Record::from_rdata(name, 60, RData::CNAME(CNAME(n(to)))));
                }
            }
            _ => {}
        }
        m
    }
}

/// Starts the fake on one port for UDP and TCP.
async fn fake() -> (SocketAddr, Arc<Fake>) {
    let fake = Arc::new(Fake {
        slow_asked: AtomicUsize::new(0),
    });
    let (udp, tcp) = loop {
        let udp = UdpSocket::bind("127.0.0.1:0").await.expect("test setup");
        let port = udp.local_addr().expect("test setup").port();
        if let Ok(tcp) = TcpListener::bind(("127.0.0.1", port)).await {
            break (udp, tcp);
        }
    };
    let addr = udp.local_addr().expect("test setup");
    let f = fake.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let (n, from) = udp.recv_from(&mut buf).await.expect("test setup");
            if let Ok(q) = Message::from_vec(&buf[..n]) {
                let a = f.answer(&q, false).to_vec().expect("test setup");
                udp.send_to(&a, from).await.expect("test setup");
            }
        }
    });
    let f = fake.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = tcp.accept().await.expect("test setup");
            let f = f.clone();
            tokio::spawn(async move {
                let len = usize::from(s.read_u16().await.expect("test setup"));
                let mut buf = vec![0u8; len];
                s.read_exact(&mut buf).await.expect("test setup");
                let q = Message::from_vec(&buf).expect("test setup");
                let a = f.answer(&q, true).to_vec().expect("test setup");
                s.write_all(&u16::try_from(a.len()).expect("test setup").to_be_bytes())
                    .await
                    .expect("test setup");
                s.write_all(&a).await.expect("test setup");
            });
        }
    });
    (addr, fake)
}

fn check(dns: SocketAddr) -> PropagationCheck {
    PropagationCheck {
        resolvers: vec![dns],
        nameservers: Vec::new(),
        nameserver_port: dns.port(),
    }
}

fn record(name: &str) -> Vec<(String, String)> {
    vec![(
        format!("_acme-challenge.{name}.example.test."),
        VALUE.into(),
    )]
}

#[tokio::test]
async fn a_record_is_awaited_on_the_zones_nameservers() {
    let (dns, fake) = fake().await;
    let started = std::time::Instant::now();
    wait_visible(&record("slow"), &check(dns), Duration::from_secs(20))
        .await
        .expect("test setup");
    assert_eq!(fake.slow_asked.load(Ordering::SeqCst), 3);
    assert!(
        started.elapsed() >= Duration::from_secs(4),
        "two rounds waited: {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_record_never_served_fails_within_the_limit_with_the_reason() {
    let (dns, _) = fake().await;
    let started = std::time::Instant::now();
    let err = wait_visible(&record("none"), &check(dns), Duration::from_secs(3))
        .await
        .unwrap_err();
    assert!(
        started.elapsed() < Duration::from_secs(6),
        "{:?}",
        started.elapsed()
    );
    assert!(
        err.contains("_acme-challenge.none.example.test.")
            && err.contains(&format!("not yet served by 127.0.0.1:{}", dns.port())),
        "{err}"
    );
}

#[tokio::test]
async fn cnames_are_followed_and_truncated_answers_asked_over_tcp() {
    let (dns, _) = fake().await;
    let mut both = record("cn");
    both.extend(record("big"));
    wait_visible(&both, &check(dns), Duration::from_secs(5))
        .await
        .expect("test setup");
}

#[tokio::test]
async fn named_nameservers_are_asked_directly() {
    let (dns, _) = fake().await;
    // No resolver at all: the zone is not looked up.
    let direct = PropagationCheck {
        resolvers: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 9))],
        nameservers: vec![dns],
        nameserver_port: 53,
    };
    wait_visible(&record("cn"), &direct, Duration::from_secs(5))
        .await
        .expect("test setup");
    // A nameserver that does not answer: named in the error.
    let silent = UdpSocket::bind("127.0.0.1:0").await.expect("test setup");
    let dead = PropagationCheck {
        nameservers: vec![silent.local_addr().expect("test setup")],
        ..direct
    };
    // The limit holds inside a round too (a question may take 3 s).
    let started = std::time::Instant::now();
    let err = wait_visible(&record("cn"), &dead, Duration::from_secs(1))
        .await
        .unwrap_err();
    assert!(
        started.elapsed() < Duration::from_millis(1800),
        "{:?}",
        started.elapsed()
    );
    assert!(err.contains("did not finish in time"), "{err}");
}

#[tokio::test]
async fn a_nameserver_is_served_when_one_of_its_addresses_answers() {
    let (dns, _) = fake().await;
    wait_visible(
        &[("_acme-challenge.dual.test.".into(), VALUE.into())],
        &check(dns),
        Duration::from_secs(5),
    )
    .await
    .expect("its IPv4 address answers; the IPv6 one is passed over");
}

#[tokio::test]
async fn a_record_goes_to_the_end_of_its_cname() {
    let (dns, _) = fake().await;
    let at = async |name: &str| record_name(name, Some(&check(dns))).await;
    let end = Ok(Some("end.led.test.".to_owned()));
    assert_eq!(at("_acme-challenge.led.example.test.").await, end);
    assert_eq!(at("_acme-challenge.none.example.test.").await, Ok(None));
    // A record of its own comes before a wildcard's CNAME.
    assert_eq!(at("_acme-challenge.wild.test.").await, Ok(None));
    let circle = at("_acme-challenge.loop.test.").await;
    assert!(matches!(circle, Err(NoPlace::Unknown(e)) if e.contains("CNAMEs")));
    // Nobody answers: an error, so an order asks no more.
    let silent = UdpSocket::bind("127.0.0.1:0").await.expect("test setup");
    let nobody = check(silent.local_addr().expect("test setup"));
    let asked = record_name("_acme-challenge.a.test.", Some(&nobody)).await;
    assert!(matches!(asked, Err(NoPlace::Unknown(_))));
}

/// Whoever has the CNAME chooses where the record goes: not to a name that
/// is in use, which a new record could take out of a wildcard.
#[tokio::test]
async fn a_cname_does_not_lead_to_names_in_use() {
    let (dns, _) = fake().await;
    let at = async |name: &str| record_name(name, Some(&check(dns))).await;
    for (from, why) in [
        ("app", "app.used.test. has A records"),
        ("mail", "mail.used.test. has MX records"),
        ("spf", "spf.used.test. has TXT records"),
        ("broken", "could not be looked up"),
        ("below", "shop.only.test. is served by a wildcard"),
        ("deep", "a.shop.only.test. is served by a wildcard"),
        ("turns", "app.turns.test. is served by a wildcard"),
    ] {
        let refused = at(&format!("_acme-challenge.{from}.test.")).await;
        assert!(
            matches!(&refused, Err(NoPlace::Taken(e)) if e.contains(why)),
            "{from}: {refused:?}"
        );
    }
    let old = Ok(Some("old.used.test.".to_owned()));
    assert_eq!(at("_acme-challenge.old.test.").await, old);
    let made = at("_acme-challenge.made.test.").await;
    assert!(made.is_ok_and(|m| m.is_some_and(|m| m.ends_with(".app.used.test."))));
    // Names that are there themselves stay when one is made below them.
    for (from, to) in [
        ("zone", "only.test."),
        ("own", "own.both.test."),
        ("sub", "sub.two.test."),
        ("alone", "alone.refused.test."),
    ] {
        let end = Ok(Some(format!("_acme-challenge.{to}")));
        assert_eq!(at(&format!("_acme-challenge.{from}.test.")).await, end);
    }
}
