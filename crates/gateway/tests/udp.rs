//! UDP routing: sessions by client, answers from the address asked, targets
//! that refuse, limits, forged clients, configuration changes and draining.

mod common;

use common::*;
use ployrix_gateway::Gateway;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

/// Answers each datagram with its name and what it got; counts them.
struct Echo {
    addr: SocketAddr,
    got: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Echo {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn echo(name: &'static str) -> Echo {
    echo_on(name, "127.0.0.1:0".parse().expect("address")).await
}

async fn echo_on(name: &'static str, at: SocketAddr) -> Echo {
    let s = UdpSocket::bind(at).await.expect("bind");
    let addr = s.local_addr().expect("address");
    let got = Arc::new(AtomicUsize::new(0));
    let count = got.clone();
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        while let Ok((n, from)) = s.recv_from(&mut buf).await {
            count.fetch_add(1, Ordering::SeqCst);
            if buf[..n].starts_with(b"silent") {
                continue;
            }
            let answer = [name.as_bytes(), b":", &buf[..n]].concat();
            let _ = s.send_to(&answer, from).await;
        }
    });
    Echo { addr, got, task }
}

/// An address nobody answers at (with the ICMP message that says so). Only
/// the system may listen there: a port that was free a moment ago can be
/// another test's by now.
fn nobody() -> SocketAddr {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let port = 1 + NEXT.fetch_add(1, Ordering::Relaxed) % 6;
    SocketAddr::from(([127, 0, 0, 1], port))
}

async fn client(to: SocketAddr) -> UdpSocket {
    let s = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    s.connect(to).await.expect("connect");
    s
}

async fn answer(s: &UdpSocket) -> Option<String> {
    let mut buf = vec![0u8; 65_536];
    let n = tokio::time::timeout(Duration::from_secs(2), s.recv(&mut buf)).await;
    let n = n.ok()?.expect("receive");
    Some(String::from_utf8_lossy(&buf[..n]).into_owned())
}

async fn ask(s: &UdpSocket, what: &str) -> Option<String> {
    s.send(what.as_bytes()).await.expect("send");
    answer(s).await
}

fn document(targets: &[SocketAddr], more: Value) -> Value {
    let targets: Vec<Value> = targets
        .iter()
        .map(|t| json!({"address": t.to_string()}))
        .collect();
    let mut d = json!({
        "version": 1,
        "listeners": [{"name": "dns", "address": "127.0.0.1:0", "protocol": "udp"}],
        "upstreams": [{"id": "u", "tenant": "t", "targets": targets}],
        "udp_routes": [{"id": "r", "tenant": "t", "listeners": ["dns"], "upstream": "u"}]
    });
    for (k, v) in more.as_object().expect("object") {
        d[k] = v.clone();
    }
    d
}

/// The same with a website at `w.test` on the listener `web`.
fn with_web(mut d: Value, target: SocketAddr) -> Value {
    let mut add = |section: &str, item: Value| {
        d[section].as_array_mut().expect("list").push(item);
    };
    add(
        "listeners",
        json!({"name": "web", "address": "127.0.0.1:0", "protocol": "http"}),
    );
    add(
        "upstreams",
        json!({"id": "w", "tenant": "t", "targets": [{"address": target.to_string()}]}),
    );
    d["routes"] = json!([{"id": "w", "tenant": "t", "listeners": ["web"], "hosts": ["w.test"],
                          "action": {"type": "forward", "upstream": "w"}}]);
    d
}

async fn gateway(d: Value) -> (Arc<Gateway>, SocketAddr) {
    let gw = Gateway::new(None);
    gw.apply(config(d)).await.expect("apply");
    let at = gw.listener_addr("dns").await.expect("address");
    (gw, at)
}

fn count(gw: &Gateway, outcome: &str) -> u64 {
    let metrics = gw.metrics().encode();
    let line = metrics.lines().find(|l| {
        l.contains("udp_sessions_total{") && l.contains(&format!("outcome=\"{outcome}\""))
    });
    line.map_or(0, |l| {
        l.rsplit(' ')
            .next()
            .expect("value")
            .parse()
            .expect("number")
    })
}

fn open(gw: &Gateway) -> i64 {
    let metrics = gw.metrics().encode();
    let line = metrics
        .lines()
        .find(|l| l.contains("connections_active{listener=\"dns\"}"));
    line.map_or(0, |l| {
        l.rsplit(' ')
            .next()
            .expect("value")
            .parse()
            .expect("number")
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_client_gets_its_own_answers() {
    let (a, b) = (echo("a").await, echo("b").await);
    let (gw, at) = gateway(document(&[a.addr, b.addr], json!({}))).await;
    let mut names = std::collections::BTreeSet::new();
    let mut clients = Vec::new();
    for i in 0..8 {
        let c = client(at).await;
        let first = ask(&c, &format!("{i}")).await.expect("an answer");
        let (name, what) = first.split_once(':').expect("name");
        assert_eq!(what, i.to_string());
        names.insert(name.to_owned());
        clients.push((c, name.to_owned()));
    }
    assert_eq!(names.len(), 2, "both targets are used");
    // A client stays with its target, however they take turns.
    for round in 0..5 {
        for (i, (c, name)) in clients.iter().enumerate() {
            let what = format!("{i}.{round}");
            assert_eq!(ask(c, &what).await, Some(format!("{name}:{what}")));
        }
    }
    assert_eq!(count(&gw, "forwarded"), 8);
    assert_eq!(open(&gw), 8);

    // Empty datagrams and the largest there are arrive as they were sent.
    // (macOS lets no larger one than 9,216 bytes out by default.)
    let (c, name) = &clients[0];
    assert_eq!(ask(c, "").await, Some(format!("{name}:")));
    let most = if cfg!(target_os = "linux") {
        65_000
    } else {
        9_000
    };
    let large = "x".repeat(most);
    assert_eq!(ask(c, &large).await, Some(format!("{name}:{large}")));
}

/// The first datagram is not lost with a target that refuses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_target_that_refuses_is_left_for_another() {
    let good = echo("good").await;
    let (gw, at) = gateway(document(&[nobody(), good.addr, nobody()], json!({}))).await;
    for i in 0..12 {
        let c = client(at).await;
        assert_eq!(ask(&c, &format!("{i}")).await, Some(format!("good:{i}")));
    }
    assert_eq!(good.got.load(Ordering::SeqCst), 12, "none came twice");
    drop(gw);

    // None at all: the session ends, and nothing hangs.
    let (gw, at) = gateway(document(&[nobody()], json!({}))).await;
    let c = client(at).await;
    c.send(b"x").await.expect("send");
    let none = || open(&gw) == 0 && count(&gw, "no_target") > 0;
    assert!(eventually(Duration::from_secs(5), none).await);
}

/// A target that goes away after its answers: the client begins anew at
/// another one with its next datagram.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_outlives_its_target() {
    let (a, b) = (echo("a").await, echo("b").await);
    let (_gw, at) = gateway(document(&[a.addr, b.addr], json!({}))).await;
    let c = client(at).await;
    let first = ask(&c, "1").await.expect("an answer");
    assert_eq!(ask(&c, "2").await.expect("an answer")[..2], first[..2]);
    let (gone, left) = if first.starts_with('a') {
        (a, "b")
    } else {
        (b, "a")
    };
    gone.task.abort();
    let mut answered = None;
    for i in 0..20 {
        c.send(format!("{i}").as_bytes()).await.expect("send");
        let mut buf = [0u8; 64];
        let got = tokio::time::timeout(Duration::from_millis(200), c.recv(&mut buf)).await;
        if let Ok(Ok(n)) = got {
            answered = Some(String::from_utf8_lossy(&buf[..n]).into_owned());
            break;
        }
    }
    let answered = answered.expect("an answer from the other target");
    assert!(answered.starts_with(left), "{answered}");
}

/// Answers come from the target alone, not from whoever finds the port.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_target_can_answer() {
    let target = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let (_gw, at) = gateway(document(
        &[target.local_addr().expect("address")],
        json!({}),
    ))
    .await;
    let c = client(at).await;
    c.send(b"question").await.expect("send");
    let mut buf = [0u8; 64];
    let (_, session) = target.recv_from(&mut buf).await.expect("receive");
    let other = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    other.send_to(b"forged", session).await.expect("send");
    tokio::time::sleep(Duration::from_millis(100)).await;
    target.send_to(b"true", session).await.expect("send");
    assert_eq!(answer(&c).await.as_deref(), Some("true"));
}

/// A client that shows it exists is not pushed out by those that do not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forged_clients_do_not_push_out_real_ones() {
    let e = echo("e").await;
    let limits = json!({"limits": {"max_connections_per_listener": 16,
                                   "max_connections_per_client": 0}});
    let (gw, at) = gateway(document(&[e.addr], limits)).await;
    let real = client(at).await;
    for i in 0..3 {
        assert_eq!(ask(&real, &format!("{i}")).await, Some(format!("e:{i}")));
    }
    // 200 senders of one datagram each, which has no answer.
    let mut forged = Vec::new();
    for _ in 0..200 {
        let c = client(at).await;
        c.send(b"silent").await.expect("send");
        forged.push(c);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(open(&gw) <= 16, "{}", open(&gw));
    // The real one goes on, in the same session, and new ones find a place.
    let before = count(&gw, "forwarded");
    assert_eq!(ask(&real, "still").await.as_deref(), Some("e:still"));
    assert_eq!(count(&gw, "forwarded"), before);
    let new = client(at).await;
    assert_eq!(ask(&new, "new").await.as_deref(), Some("e:new"));
    assert!(count(&gw, "replaced") >= 180, "{}", count(&gw, "replaced"));
}

/// Whoever writes someone's address on datagrams does not use up that
/// address's connections.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn datagrams_do_not_take_a_clients_connections() {
    let e = echo("e").await;
    let web = upstream("web").await;
    let limits = json!({"limits": {"max_connections_per_client": 4}});
    let (gw, at) = gateway(with_web(document(&[e.addr], limits), web.addr)).await;
    let mut forged = Vec::new();
    for _ in 0..30 {
        let c = client(at).await;
        c.send(b"silent").await.expect("send");
        forged.push(c);
    }
    assert!(eventually(Duration::from_secs(5), || count(&gw, "forwarded") == 30).await);
    assert_eq!(open(&gw), 4);
    let web = HttpClient::new(gw.listener_addr("web").await.expect("address"));
    assert_eq!(web.get("w.test", "/").await.0, 200);
}

/// Forged clients that send again, as if they had seen the answer: they
/// have to go on sending to keep their places.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quiet_clients_make_room_for_new_ones() {
    let e = echo("e").await;
    let limits = json!({"limits": {"max_connections_per_listener": 16,
                                   "max_connections_per_client": 0}});
    let (gw, at) = gateway(document(&[e.addr], limits)).await;
    let mut forged = Vec::new();
    for _ in 0..15 {
        let c = client(at).await;
        for _ in 0..2 {
            assert!(ask(&c, "x").await.is_some());
        }
        forged.push(c);
    }
    let real = client(at).await;
    for i in 0..15 {
        assert_eq!(ask(&real, &format!("{i}")).await, Some(format!("e:{i}")));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!((open(&gw), count(&gw, "replaced")), (16, 0));
    for i in 0..5 {
        let new = client(at).await;
        assert_eq!(ask(&new, "new").await.as_deref(), Some("e:new"), "{i}");
    }
    // Not the one that is busy.
    assert_eq!(count(&gw, "forwarded"), 21);
    assert_eq!(ask(&real, "still").await.as_deref(), Some("e:still"));
    assert_eq!(count(&gw, "forwarded"), 21);
}

/// What all listeners share is not one listener's to use up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_on_one_listener_leaves_the_others_their_share() {
    let e = echo("e").await;
    let limits = json!({"limits": {"max_connections": 32, "max_connections_per_client": 0}});
    let mut d = document(&[e.addr], limits);
    d["listeners"]
        .as_array_mut()
        .expect("list")
        .push(json!({"name": "other", "address": "127.0.0.1:0", "protocol": "udp"}));
    d["upstreams"]
        .as_array_mut()
        .expect("list")
        .push(json!({"id": "o", "tenant": "o", "targets": [{"address": e.addr.to_string()}]}));
    d["udp_routes"]
        .as_array_mut()
        .expect("list")
        .push(json!({"id": "o", "tenant": "o", "listeners": ["other"], "upstream": "o"}));
    let (gw, at) = gateway(d).await;
    let other = gw.listener_addr("other").await.expect("address");
    // (Busy ones too: a flood can be that.)
    let mut flood = Vec::new();
    for i in 0..60 {
        let c = client(at).await;
        c.send(b"x").await.expect("send");
        if i >= 40 {
            answer(&c).await;
            c.send(b"x").await.expect("send");
        }
        flood.push(c);
    }
    let mut clients = Vec::new();
    for i in 0..8 {
        let c = client(other).await;
        for _ in 0..2 {
            assert_eq!(ask(&c, "x").await.as_deref(), Some("e:x"), "{i}");
        }
        clients.push(c);
    }
    // And they keep it while the flood goes on.
    for _ in 0..40 {
        let c = client(at).await;
        c.send(b"x").await.expect("send");
        flood.push(c);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    for c in &clients {
        assert_eq!(ask(c, "y").await.as_deref(), Some("e:y"));
    }
    let metrics = gw.metrics().encode();
    let line = "connections_active{listener=\"other\"} 8";
    assert!(metrics.contains(line), "{metrics}");
}

/// Datagrams that nobody answers say nothing about a target: anyone can
/// send them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silence_does_not_take_a_target_out() {
    let (a, b, spare) = (echo("a").await, echo("b").await, echo("spare").await);
    let mut d = document(&[a.addr, b.addr], json!({}));
    d["upstreams"][0]["fallback"] = json!("s");
    d["upstreams"][0]["passive_health"] = json!({"max_failures": 1, "ejection_seconds": 60});
    d["upstreams"]
        .as_array_mut()
        .expect("list")
        .push(json!({"id": "s", "tenant": "t", "targets": [{"address": spare.addr.to_string()}]}));
    let (gw, at) = gateway(d).await;
    assert!(ask(&client(at).await, "x").await.is_some());
    let mut silent = Vec::new();
    for _ in 0..8 {
        let c = client(at).await;
        c.send(b"silent").await.expect("send");
        silent.push(c);
    }
    tokio::time::sleep(Duration::from_millis(10_300)).await;
    let before = (a.got.load(Ordering::SeqCst), b.got.load(Ordering::SeqCst));
    for c in &silent {
        c.send(b"silent").await.expect("send");
    }
    // Each goes to the other target with it.
    let all = || a.got.load(Ordering::SeqCst) + b.got.load(Ordering::SeqCst);
    assert!(eventually(Duration::from_secs(5), || all() >= before.0 + before.1 + 8).await);
    for i in 0..6 {
        let answered = ask(&client(at).await, "y").await.expect("an answer");
        assert!(!answered.starts_with("spare"), "{i}: {answered}");
    }
    assert_eq!(spare.got.load(Ordering::SeqCst), 0);
    drop(gw);
}

/// UDP clients leave a quarter of the gateway's places to connections.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_clients_do_not_take_every_connection() {
    let e = echo("e").await;
    let web = upstream("web").await;
    let limits = json!({"limits": {"max_connections": 16, "max_connections_per_client": 0}});
    let (gw, at) = gateway(with_web(document(&[e.addr], limits), web.addr)).await;
    let mut talking = Vec::new();
    for i in 0..30 {
        let c = client(at).await;
        c.send(b"1").await.expect("send");
        if i < 12 {
            assert!(answer(&c).await.is_some());
            assert!(ask(&c, "2").await.is_some());
        }
        talking.push(c);
    }
    assert!(eventually(Duration::from_secs(5), || count(&gw, "overloaded") == 18).await);
    assert_eq!(open(&gw), 12);
    let web = HttpClient::new(gw.listener_addr("web").await.expect("address"));
    assert_eq!(web.get("w.test", "/").await.0, 200);
}

/// Connections that are open beside a flood do not keep new clients out: one
/// comes for one that goes, whatever the connections have.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_connections_do_not_shut_udp_out_in_a_flood() {
    let (a, b) = (echo("a").await, echo("b").await);
    let web = upstream("web").await;
    let limits = json!({"limits": {"max_connections": 32, "max_connections_per_client": 0}});
    let mut d = with_web(document(&[a.addr], limits), web.addr);
    let mut add = |section: &str, item: Value| {
        d[section].as_array_mut().expect("list").push(item);
    };
    add(
        "listeners",
        json!({"name": "two", "address": "127.0.0.1:0", "protocol": "udp"}),
    );
    add(
        "upstreams",
        json!({"id": "v", "tenant": "o", "targets": [{"address": b.addr.to_string()}]}),
    );
    add(
        "udp_routes",
        json!({"id": "q", "tenant": "o", "listeners": ["two"], "upstream": "v"}),
    );
    let (gw, one) = gateway(d).await;
    let two = gw.listener_addr("two").await.expect("address");
    let web = gw.listener_addr("web").await.expect("address");
    let flood = async || {
        let mut forged = Vec::new();
        for _ in 0..40 {
            let c = client(one).await;
            c.send(b"silent").await.expect("send");
            forged.push(c);
        }
        forged
    };
    let mut connections = Vec::new();
    for n in 0..=10 {
        let _forged = flood().await;
        for at in [one, two] {
            assert!(
                ask(&client(at).await, "real").await.is_some(),
                "{n} connections, {at}"
            );
        }
        connections.push(tokio::net::TcpStream::connect(web).await.expect("connect"));
        // Accepted before the next flood.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(count(&gw, "replaced") > 0);
    // UDP never has more than its three quarters.
    assert!(open(&gw) <= 24, "{}", open(&gw));
    drop(connections);
}

/// One address cannot take all places.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_address_has_so_many_sessions() {
    let e = echo("e").await;
    let limits = json!({"limits": {"max_connections_per_client": 3}});
    let (gw, at) = gateway(document(&[e.addr], limits)).await;
    let mut talking = Vec::new();
    for i in 0..3 {
        let c = client(at).await;
        assert!(ask(&c, "1").await.is_some());
        assert!(ask(&c, "2").await.is_some(), "{i}");
        talking.push(c);
    }
    let fourth = client(at).await;
    assert_eq!(ask(&fourth, "x").await, None);
    assert_eq!(count(&gw, "overloaded"), 1);
    assert_eq!(open(&gw), 3);
    for c in &talking {
        assert!(ask(c, "3").await.is_some());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_quiet_client_is_forgotten() {
    let e = echo("e").await;
    let route = json!({"udp_routes": [{"id": "r", "tenant": "t", "listeners": ["dns"],
                                       "upstream": "u", "idle_timeout_seconds": 1}]});
    let (gw, at) = gateway(document(&[e.addr], route)).await;
    let c = client(at).await;
    // Datagrams either way keep it.
    for i in 0..4 {
        assert!(ask(&c, &format!("{i}")).await.is_some());
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(count(&gw, "forwarded"), 1);
    let quiet = Instant::now();
    assert!(eventually(Duration::from_secs(5), || open(&gw) == 0).await);
    assert!(
        quiet.elapsed() < Duration::from_secs(2),
        "{:?}",
        quiet.elapsed()
    );
    assert!(ask(&c, "again").await.is_some());
    assert_eq!(count(&gw, "forwarded"), 2);
}

/// A new configuration holds for open sessions with their next datagram.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_configuration_holds_for_open_sessions() {
    let (a, b) = (echo("a").await, echo("b").await);
    let (gw, at) = gateway(document(&[a.addr], json!({}))).await;
    let c = client(at).await;
    assert_eq!(ask(&c, "1").await.as_deref(), Some("a:1"));
    // The same target among others: it stays.
    gw.apply(config(document(&[b.addr, a.addr], json!({}))))
        .await
        .expect("apply");
    assert_eq!(gw.listener_addr("dns").await, Some(at));
    assert_eq!(ask(&c, "2").await.as_deref(), Some("a:2"));
    assert_eq!(count(&gw, "forwarded"), 1);
    // Its target is gone.
    gw.apply(config(document(&[b.addr], json!({}))))
        .await
        .expect("apply");
    assert_eq!(ask(&c, "3").await.as_deref(), Some("b:3"));
    // Its address is refused.
    let blocked = json!({"blocklist": {"addresses": ["127.0.0.0/8"]}});
    gw.apply(config(document(&[b.addr], blocked)))
        .await
        .expect("apply");
    assert_eq!(ask(&c, "4").await, None);
    assert_eq!(count(&gw, "blocked"), 1);
    // The listener is gone: so is its address.
    let mut without = document(&[b.addr], json!({}));
    without["listeners"] = json!([]);
    without["udp_routes"] = json!([]);
    gw.apply(config(without)).await.expect("apply");
    let free = || std::net::UdpSocket::bind(at).is_ok();
    assert!(eventually(Duration::from_secs(5), free).await);
    assert_eq!(open(&gw), 0);
}

/// It holds also for a client that only listens: its target's datagrams
/// stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_configuration_holds_for_clients_that_only_listen() {
    let target = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let to = target.local_addr().expect("address");
    let (gw, at) = gateway(document(&[to], json!({}))).await;
    let c = client(at).await;
    c.send(b"subscribe").await.expect("send");
    let mut buf = [0u8; 64];
    let (_, session) = target.recv_from(&mut buf).await.expect("receive");
    target.send_to(b"1", session).await.expect("send");
    assert_eq!(answer(&c).await.as_deref(), Some("1"));
    // One that changes nothing for it.
    let more = json!({"limits": {"max_connections_per_client": 9}});
    gw.apply(config(document(&[to], more)))
        .await
        .expect("apply");
    target.send_to(b"2", session).await.expect("send");
    assert_eq!(answer(&c).await.as_deref(), Some("2"));
    let blocked = json!({"blocklist": {"addresses": ["127.0.0.0/8"]}});
    gw.apply(config(document(&[to], blocked)))
        .await
        .expect("apply");
    target.send_to(b"3", session).await.expect("send");
    assert!(eventually(Duration::from_secs(5), || open(&gw) == 0).await);
    assert_eq!(answer(&c).await, None);
}

/// While the gateway stops, answers on their way arrive; nobody new is let
/// in, and it is over soon.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn draining_lets_answers_arrive() {
    let target = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let (gw, at) = gateway(document(
        &[target.local_addr().expect("address")],
        json!({}),
    ))
    .await;
    let c = client(at).await;
    c.send(b"question").await.expect("send");
    let mut buf = [0u8; 64];
    let (_, session) = target.recv_from(&mut buf).await.expect("receive");
    let began = Instant::now();
    let draining = tokio::spawn({
        let gw = gw.clone();
        async move { gw.drain(Duration::from_secs(20)).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    target.send_to(b"late", session).await.expect("send");
    assert_eq!(answer(&c).await.as_deref(), Some("late"));
    let new = client(at).await;
    let _ = new.send(b"new").await;
    let mut buf = [0u8; 64];
    let got = tokio::time::timeout(Duration::from_millis(300), target.recv_from(&mut buf)).await;
    assert!(got.is_err(), "a new client was let in");
    assert!(draining.await.expect("drain"), "drained");
    assert!(
        began.elapsed() < Duration::from_secs(8),
        "{:?}",
        began.elapsed()
    );
}

/// A target that is the gateway itself: the datagram does not go round.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_datagram_does_not_go_round() {
    let at = common::ports::free_port();
    let mut d = document(&[at], json!({}));
    d["listeners"][0]["address"] = json!(at.to_string());
    let (gw, at) = gateway(d).await;
    let c = client(at).await;
    c.send(b"round and round").await.expect("send");
    assert!(eventually(Duration::from_secs(5), || count(&gw, "loop") == 1).await);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!((count(&gw, "loop"), count(&gw, "forwarded")), (1, 1));
    assert_eq!(open(&gw), 1);
}

/// One that says it is from a target: whatever answers it would be
/// answered in turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_datagram_from_a_target_does_not_go_round() {
    let target = echo("e").await;
    let s = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let as_target = s.local_addr().expect("address");
    let (gw, at) = gateway(document(&[target.addr, as_target], json!({}))).await;
    s.send_to(b"round", at).expect("send");
    assert!(eventually(Duration::from_secs(5), || count(&gw, "loop") == 1).await);
    assert_eq!(count(&gw, "forwarded"), 0);
    assert!(ask(&client(at).await, "x").await.is_some());
}

/// Nor by way of another route: its targets, and those of the fallback, are
/// no clients either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_datagram_from_another_routes_target_does_not_go_round() {
    let target = echo("e").await;
    let own = || std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let address = |s: &std::net::UdpSocket| s.local_addr().expect("address");
    let from = [own(), own()];
    let [theirs, spare] = from.each_ref().map(address);
    let mut d = document(&[target.addr], json!({}));
    let mut add = |section: &str, item: Value| {
        d[section].as_array_mut().expect("list").push(item);
    };
    add(
        "listeners",
        json!({"name": "two", "address": "127.0.0.1:0", "protocol": "udp"}),
    );
    add(
        "upstreams",
        json!({"id": "v", "tenant": "t", "fallback": "f",
                            "targets": [{"address": theirs.to_string()}]}),
    );
    add(
        "upstreams",
        json!({"id": "f", "tenant": "t", "targets": [{"address": spare.to_string()}]}),
    );
    add(
        "udp_routes",
        json!({"id": "q", "tenant": "t", "listeners": ["two"], "upstream": "v"}),
    );
    let (gw, at) = gateway(d).await;
    for (n, s) in (1..).zip(&from) {
        s.send_to(b"round", at).expect("send");
        assert!(
            eventually(Duration::from_secs(5), || count(&gw, "loop") == n).await,
            "{n}"
        );
    }
    assert_eq!(count(&gw, "forwarded"), 0);
    assert!(ask(&client(at).await, "x").await.is_some());
}

/// A client whose target is gone goes to one there is now, not to one that
/// was there when it began.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_moves_to_the_targets_of_the_new_configuration() {
    let (old, new) = (echo("old").await, echo("new").await);
    let mute = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let mute_at = mute.local_addr().expect("address");
    let (gw, at) = gateway(document(&[mute_at, old.addr], json!({}))).await;
    // One that has been sent to the target that says nothing.
    let mut buf = [0u8; 64];
    let c = loop {
        let c = client(at).await;
        c.send(b"1").await.expect("send");
        let got = tokio::time::timeout(Duration::from_millis(300), mute.recv(&mut buf)).await;
        if got.is_ok() {
            break c;
        }
    };
    let d = document(&[mute_at, new.addr], json!({}));
    gw.apply(config(d)).await.expect("apply");
    let before = old.got.load(Ordering::SeqCst);
    drop(mute);
    let mut answered = None;
    for _ in 0..10 {
        c.send(b"2").await.expect("send");
        let got = tokio::time::timeout(Duration::from_millis(300), c.recv(&mut buf)).await;
        if let Ok(Ok(n)) = got {
            answered = Some(String::from_utf8_lossy(&buf[..n]).into_owned());
            break;
        }
    }
    let answered = answered.expect("an answer");
    assert!(answered.starts_with("new:"), "{answered}");
    assert_eq!(old.got.load(Ordering::SeqCst), before);
}

/// A flood does not keep the places UDP had before `max_connections` was
/// lowered: a quarter of the new limit is for connections.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lowered_limit_leaves_room_for_connections_in_a_flood() {
    let e = echo("e").await;
    let web = upstream("web").await;
    let with = |most: u32| {
        let limits = json!({"limits": {"max_connections": most, "max_connections_per_client": 0}});
        config(with_web(document(&[e.addr], limits), web.addr))
    };
    let gw = Gateway::new(None);
    gw.apply(with(64)).await.expect("apply");
    let at = gw.listener_addr("dns").await.expect("address");
    let web = HttpClient::new(gw.listener_addr("web").await.expect("address"));
    let mut forged = Vec::new();
    let mut flood = async |n: usize| {
        for _ in 0..n {
            let c = client(at).await;
            c.send(b"silent").await.expect("send");
            forged.push(c);
        }
    };
    flood(60).await;
    assert!(eventually(Duration::from_secs(5), || open(&gw) == 48).await);
    gw.apply(with(32)).await.expect("apply");
    for _ in 0..40 {
        flood(1).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        eventually(Duration::from_secs(5), || open(&gw) <= 24).await,
        "{}",
        open(&gw)
    );
    assert_eq!(web.get("w.test", "/").await.0, 200);
    // From there on one comes for one that goes.
    assert!(ask(&client(at).await, "real").await.is_some());
}

/// Not from clients that go on either, and with nobody new.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lowered_limit_leaves_room_for_connections_beside_busy_clients() {
    let e = echo("e").await;
    let web = upstream("web").await;
    let with = |most: u32| {
        let limits = json!({"limits": {"max_connections": most, "max_connections_per_client": 0}});
        config(with_web(document(&[e.addr], limits), web.addr))
    };
    let gw = Gateway::new(None);
    gw.apply(with(64)).await.expect("apply");
    let at = gw.listener_addr("dns").await.expect("address");
    let web = HttpClient::new(gw.listener_addr("web").await.expect("address"));
    let mut busy = Vec::new();
    for _ in 0..48 {
        let c = client(at).await;
        for _ in 0..2 {
            assert!(ask(&c, "busy").await.is_some());
        }
        busy.push(c);
    }
    assert_eq!(open(&gw), 48);
    // The one that was last heard stays.
    gw.apply(with(32)).await.expect("apply");
    assert!(
        eventually(Duration::from_secs(5), || open(&gw) == 24).await,
        "{}",
        open(&gw)
    );
    assert_eq!(web.get("w.test", "/").await.0, 200);
    // A higher one ends nothing, and none sets no bound.
    for most in [40, 0] {
        gw.apply(with(most)).await.expect("apply");
        assert_eq!(open(&gw), 24);
    }
}
