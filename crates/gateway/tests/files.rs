//! Files of static sites as they are sent: large ones by the kernel where it
//! can, those that are asked for again and again without looking for them
//! each time. Neither may show: not in what arrives, not in when a change
//! shows, and not in what a client may hold up.
#![cfg(feature = "hosting")]

mod common;

use common::*;
use ployrix_gateway::Gateway;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// `len` bytes that differ from place to place and from `seed` to `seed`.
fn bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn site(root: &Path, action: Value, limits: Value, middlewares: Value) -> Value {
    let mut site = json!({"type": "static", "root": root});
    for (k, v) in action.as_object().expect("object") {
        site[k] = v.clone();
    }
    json!({
        "version": 1,
        "limits": limits,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "routes": [{"id": "s", "tenant": "t", "listeners": ["web"], "hosts": ["h.test"],
                    "action": site, "middlewares": middlewares}]
    })
}

async fn start(cfg: Value) -> (Arc<Gateway>, SocketAddr) {
    let gw = Gateway::new(None);
    gw.apply(config(cfg)).await.expect("valid configuration");
    let addr = gw.listener_addr("web").await.expect("web listener");
    (gw, addr)
}

/// A connection, and what was read of it beyond the last answer.
struct Conn(TcpStream, Vec<u8>);

struct Answer {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().skip(1).find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case(name).then_some(v.trim())
        })
    }
}

impl Conn {
    async fn new(addr: SocketAddr) -> Self {
        Self(TcpStream::connect(addr).await.expect("connect"), Vec::new())
    }

    async fn ask(&mut self, method: &str, path: &str, headers: &str) {
        let req = format!("{method} {path} HTTP/1.1\r\nHost: h.test\r\n{headers}\r\n");
        self.0.write_all(req.as_bytes()).await.expect("request");
    }

    async fn head(&mut self) -> Answer {
        let end = loop {
            if let Some(at) = self.1.windows(4).position(|w| w == b"\r\n\r\n") {
                break at + 4;
            }
            assert!(self.more().await, "closed before the head ended");
        };
        let head = String::from_utf8(self.1.drain(..end).collect()).expect("head");
        Answer {
            status: head[9..12].parse().expect("status"),
            head,
            body: Vec::new(),
        }
    }

    /// Whether there was more to read.
    async fn more(&mut self) -> bool {
        let read = tokio::time::timeout(Duration::from_secs(20), self.0.read_buf(&mut self.1));
        matches!(read.await.expect("answered in time"), Ok(n) if n > 0)
    }

    /// The next answer, whole.
    async fn answer(&mut self, has_body: bool) -> Answer {
        let mut a = self.head().await;
        if !has_body || a.status == 304 {
            return a;
        }
        if let Some(len) = a.header("content-length") {
            let len: usize = len.parse().expect("length");
            while self.1.len() < len {
                assert!(self.more().await, "closed {} of {len}", self.1.len());
            }
            a.body = self.1.drain(..len).collect();
            return a;
        }
        assert_eq!(a.header("transfer-encoding"), Some("chunked"));
        loop {
            let line = loop {
                if let Some(at) = self.1.windows(2).position(|w| w == b"\r\n") {
                    break String::from_utf8(self.1.drain(..at + 2).collect()).expect("size");
                }
                assert!(self.more().await, "closed in a chunk");
            };
            let size = usize::from_str_radix(line.trim(), 16).expect("size");
            while self.1.len() < size + 2 {
                assert!(self.more().await, "closed in a chunk");
            }
            a.body.extend(self.1.drain(..size));
            self.1.drain(..2);
            if size == 0 {
                return a;
            }
        }
    }

    async fn get(&mut self, path: &str) -> Answer {
        self.ask("GET", path, "").await;
        self.answer(true).await
    }
}

/// Asks for `path` often enough for it to be kept.
async fn heat(c: &mut Conn, path: &str) -> Answer {
    let mut last = c.get(path).await;
    for _ in 0..40 {
        last = c.get(path).await;
    }
    last
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_arrive_whole_and_in_part() {
    let d = TempDir::new("files-whole");
    // One that is read, one of exactly the size that still is, the next, and
    // some that take many turns.
    let sizes = [0, 1, 700, 65_536, 65_537, 300_000, 3 * 1024 * 1024 + 123];
    for (i, len) in sizes.iter().enumerate() {
        let name = d.path().join(format!("{len}.bin"));
        std::fs::write(name, bytes(i as u64 + 1, *len)).expect("write");
    }
    let (_gw, addr) = start(site(d.path(), json!({}), json!({}), json!({}))).await;
    let mut c = Conn::new(addr).await;
    // (Later rounds are answered from what is kept.)
    for round in 0..14 {
        for (i, len) in sizes.iter().enumerate() {
            let all = bytes(i as u64 + 1, *len);
            let path = format!("/{len}.bin");
            let a = c.get(&path).await;
            assert_eq!((a.status, a.body.len()), (200, *len), "round {round}");
            assert!(a.body == all, "{len}, round {round}");
            assert_eq!(a.header("accept-ranges"), Some("bytes"));

            c.ask("HEAD", &path, "").await;
            let h = c.answer(false).await;
            assert_eq!(
                (h.status, h.header("content-length")),
                (200, Some(&*len.to_string()))
            );
            assert_eq!(h.header("etag"), a.header("etag"));

            let tag = a.header("etag").expect("tag").to_owned();
            c.ask("GET", &path, &format!("If-None-Match: {tag}\r\n"))
                .await;
            let n = c.answer(true).await;
            assert_eq!(n.status, 304);
            assert_eq!(n.header("etag"), Some(&*tag));
            assert_eq!(n.header("content-type"), None);
            assert_eq!(n.header("content-length"), None);

            if *len > 100 {
                let (from, to) = (len / 3, len - 7);
                let range = format!("Range: bytes={from}-{to}\r\n");
                c.ask("GET", &path, &range).await;
                let p = c.answer(true).await;
                assert_eq!(p.status, 206);
                assert_eq!(
                    p.header("content-range"),
                    Some(&*format!("bytes {from}-{to}/{len}"))
                );
                assert!(p.body == all[from..=to], "{len}, round {round}");
            }
        }
        // Several at once on one connection, the large one first.
        for len in [300_000, 700, 65_537] {
            c.ask("GET", &format!("/{len}.bin"), "").await;
        }
        for (i, len) in [(5, 300_000), (2, 700), (4, 65_537)] {
            let a = c.answer(true).await;
            assert!(a.body == bytes(i + 1, len), "{len}, round {round}");
        }
    }
}

/// Many clients read one kept file, each from its own place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clients_do_not_share_a_place_in_a_file() {
    let d = TempDir::new("files-shared");
    let len = 2_000_003;
    let all = Arc::new(bytes(9, len));
    std::fs::write(d.path().join("f.bin"), &*all).expect("write");
    let (_gw, addr) = start(site(d.path(), json!({}), json!({}), json!({}))).await;
    let clients: Vec<_> = (0..12)
        .map(|i: usize| {
            let all = all.clone();
            tokio::spawn(async move {
                let mut c = Conn::new(addr).await;
                for turn in 0..15 {
                    let from = (i * 150_001 + turn * 7_919) % len;
                    c.ask("GET", "/f.bin", &format!("Range: bytes={from}-\r\n"))
                        .await;
                    let a = c.answer(true).await;
                    assert_eq!(a.status, 206);
                    assert!(a.body == all[from..], "client {i}, turn {turn}");
                }
            })
        })
        .collect();
    for c in clients {
        c.await.expect("client");
    }
}

/// However often a file is asked for: what is done to it shows in the next
/// answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_shows_at_once() {
    let d = TempDir::new("files-change");
    let (_gw, addr) = start(site(d.path(), json!({}), json!({}), json!({}))).await;
    let mut c = Conn::new(addr).await;
    for len in [500, 400_000] {
        let file = d.path().join("app.js");
        std::fs::write(&file, bytes(1, len)).expect("write");
        assert!(heat(&mut c, "/app.js").await.body == bytes(1, len));

        // Written over, as long as before.
        std::fs::write(&file, bytes(2, len)).expect("write");
        assert!(heat(&mut c, "/app.js").await.body == bytes(2, len));
        std::fs::write(&file, bytes(3, len)).expect("write");
        assert!(c.get("/app.js").await.body == bytes(3, len), "{len}: edit");
        heat(&mut c, "/app.js").await;

        // Longer, and shorter.
        std::fs::write(&file, bytes(4, len + 9)).expect("write");
        assert!(
            c.get("/app.js").await.body == bytes(4, len + 9),
            "{len}: longer"
        );
        heat(&mut c, "/app.js").await;
        std::fs::write(&file, bytes(5, len - 9)).expect("write");
        assert!(
            c.get("/app.js").await.body == bytes(5, len - 9),
            "{len}: shorter"
        );
        heat(&mut c, "/app.js").await;

        // Another file in its place, as editors and deployments do it.
        let new = d.path().join("new.js");
        std::fs::write(&new, bytes(6, len - 9)).expect("write");
        std::fs::rename(&new, &file).expect("rename");
        assert!(
            c.get("/app.js").await.body == bytes(6, len - 9),
            "{len}: replaced"
        );
        heat(&mut c, "/app.js").await;

        // Gone, and back.
        std::fs::remove_file(&file).expect("remove");
        assert_eq!(c.get("/app.js").await.status, 404, "{len}: deleted");
        assert_eq!(c.get("/app.js").await.status, 404, "{len}: deleted");
        std::fs::write(&file, bytes(7, len)).expect("write");
        assert!(c.get("/app.js").await.body == bytes(7, len), "{len}: back");
        heat(&mut c, "/app.js").await;

        // Not for others to read any more.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |m| std::fs::set_permissions(&file, std::fs::Permissions::from_mode(m));
            mode(0o000).expect("mode");
            // (Root may read it all the same.)
            let may = std::fs::File::open(&file).is_ok();
            let a = c.get("/app.js").await;
            assert_eq!(a.status, if may { 200 } else { 404 }, "{len}: closed");
            mode(0o644).expect("mode");
        }
    }
}

/// A site that is switched by a link in it switches at once, in every file.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_switched_link_shows_at_once() {
    use std::os::unix::fs::symlink;
    let d = TempDir::new("files-link");
    for v in ["1", "2"] {
        std::fs::create_dir_all(d.path().join(v)).expect("mkdir");
        std::fs::write(d.path().join(v).join("app.js"), v).expect("write");
        std::fs::write(d.path().join(v).join("index.html"), v).expect("write");
    }
    symlink("1", d.path().join("current")).expect("link");
    symlink("1/app.js", d.path().join("one.js")).expect("link");
    let (_gw, addr) = start(site(d.path(), json!({}), json!({}), json!({}))).await;
    let mut c = Conn::new(addr).await;
    for path in ["/current/app.js", "/one.js", "/current/"] {
        assert_eq!(heat(&mut c, path).await.body, b"1", "{path}");
    }
    symlink("2", d.path().join("next")).expect("link");
    std::fs::rename(d.path().join("next"), d.path().join("current")).expect("switch");
    symlink("2/app.js", d.path().join("next")).expect("link");
    std::fs::rename(d.path().join("next"), d.path().join("one.js")).expect("switch");
    for path in ["/current/app.js", "/one.js", "/current/"] {
        assert_eq!(c.get(path).await.body, b"2", "{path}");
    }
}

/// What the file itself does not show: another folder in the place of the
/// one it was found in, and a file that now goes first as the index.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_folder_in_its_place_shows_within_a_second() {
    let d = TempDir::new("files-folder");
    for v in ["assets", "assets.new"] {
        std::fs::create_dir_all(d.path().join(v)).expect("mkdir");
        std::fs::write(d.path().join(v).join("app.js"), v).expect("write");
    }
    std::fs::write(d.path().join("index.htm"), "second").expect("write");
    let index = json!({"index": ["index.html", "index.htm"]});
    let (_gw, addr) = start(site(d.path(), index, json!({}), json!({}))).await;
    let mut c = Conn::new(addr).await;
    assert_eq!(heat(&mut c, "/assets/app.js").await.body, b"assets");
    assert_eq!(heat(&mut c, "/").await.body, b"second");
    std::fs::rename(d.path().join("assets"), d.path().join("assets.old")).expect("rename");
    std::fs::rename(d.path().join("assets.new"), d.path().join("assets")).expect("rename");
    std::fs::write(d.path().join("index.html"), "first").expect("write");
    let changed = Instant::now();
    while changed.elapsed() < Duration::from_millis(1_100) {
        c.get("/assets/app.js").await;
        c.get("/").await;
    }
    assert_eq!(c.get("/assets/app.js").await.body, b"assets.new");
    assert_eq!(c.get("/").await.body, b"first");
}

/// A file that shrinks under a download ends it: the client sees that the
/// answer is not whole, and the next one is not mistaken for the rest.
/// (Where the kernel sends the file from its own memory, what was cut off
/// and is still on its way may arrive as zeros.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_cut_short_ends_its_answer() {
    let d = TempDir::new("files-short");
    let file = d.path().join("f.bin");
    let len = 64 * 1024 * 1024;
    let all = bytes(3, len);
    std::fs::write(&file, &all).expect("write");
    let (_gw, addr) = start(site(d.path(), json!({}), json!({}), json!({}))).await;
    let mut c = Conn::new(addr).await;
    c.ask("GET", "/f.bin", "").await;
    c.ask("GET", "/f.bin", "").await;
    let a = c.head().await;
    assert_eq!(a.header("content-length"), Some(&*len.to_string()));
    std::fs::OpenOptions::new()
        .write(true)
        .open(&file)
        .and_then(|f| f.set_len(1_000))
        .expect("truncate");
    while c.more().await {}
    assert!(c.1.len() < len, "{} bytes", c.1.len());
    let as_it_was = |(got, was): (&u8, &u8)| got == was || (cfg!(target_os = "linux") && *got == 0);
    assert!(c.1.iter().zip(&all).all(as_it_was), "not from the file");
}

/// The places a download holds in the limits are free when it has ended,
/// and not before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn limits_hold_until_the_file_is_sent() {
    let d = TempDir::new("files-limits");
    let all = bytes(4, 48 * 1024 * 1024);
    std::fs::write(d.path().join("f.bin"), &all).expect("write");
    std::fs::write(d.path().join("s.txt"), "small").expect("write");
    let mut in_flight = site(d.path(), json!({}), json!({}), json!({}));
    in_flight["routes"][0]["limits"] = json!({"max_in_flight": 1});
    let per_client = json!({"max_requests_per_client": 1});
    for (cfg, refused) in [
        (in_flight, 503),
        (site(d.path(), json!({}), per_client, json!({})), 429),
    ] {
        let (_gw, addr) = start(cfg).await;
        let mut slow = Conn::new(addr).await;
        slow.ask("GET", "/f.bin", "").await;
        assert_eq!(slow.head().await.status, 200);
        let mut other = Conn::new(addr).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(other.get("/s.txt").await.status, refused);
        while slow.1.len() < all.len() {
            assert!(slow.more().await, "{} of {}", slow.1.len(), all.len());
        }
        assert!(slow.1 == all);
        let freed = Instant::now();
        while Conn::new(addr).await.get("/s.txt").await.status != 200 {
            assert!(freed.elapsed() < Duration::from_secs(5), "still {refused}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

fn counted(gw: &Gateway, kind: &str) -> bool {
    gw.metrics().encode().contains(&format!(
        "gateway_client_limit_rejections_total{{kind=\"{kind}\"}} 1"
    ))
}

async fn download(addr: SocketAddr, len: usize) {
    let mut c = Conn::new(addr).await;
    c.ask("GET", "/f.bin", "Connection: close\r\n").await;
    c.head().await;
    while c.more().await {}
    assert_eq!(c.1.len(), len);
}

/// Takes a file steadily, for as long as `takes`, and asks for it again a
/// good while after.
async fn stroll(addr: SocketAddr, len: usize, takes: Duration) {
    let socket = tokio::net::TcpSocket::new_v4().expect("socket");
    socket.set_recv_buffer_size(128 * 1024).expect("buffer");
    let mut c = Conn(socket.connect(addr).await.expect("connect"), Vec::new());
    c.ask("GET", "/f.bin", "").await;
    c.head().await;
    let begun = Instant::now();
    while c.1.len() < len {
        let due = takes.mul_f64(c.1.len() as f64 / len as f64);
        tokio::time::sleep(due.saturating_sub(begun.elapsed())).await;
        assert!(c.more().await, "cut after {} of {len} bytes", c.1.len());
    }
    assert!(begun.elapsed() > takes / 2, "no stroll");
    c.1.clear();
    tokio::time::sleep(takes / 2).await;
    c.ask("HEAD", "/f.bin", "").await;
    assert_eq!(c.answer(false).await.status, 200);
}

/// A client that takes nothing of a file any more is let go of; one that
/// takes it at its own speed is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_stops_reading_a_file_is_cut() {
    let d = TempDir::new("files-stalled");
    let len = 32 * 1024 * 1024;
    std::fs::write(d.path().join("f.bin"), bytes(5, len)).expect("write");
    let limits = json!({"client_write_timeout_ms": 500});
    let (gw, addr) = start(site(d.path(), json!({}), limits, json!({}))).await;
    download(addr, len).await;
    stroll(addr, len, Duration::from_millis(2_500)).await;
    assert!(!counted(&gw, "slow_reader"));
    let mut c = Conn::new(addr).await;
    c.ask("GET", "/f.bin", "").await;
    c.head().await;
    let asked = Instant::now();
    assert!(
        eventually(Duration::from_secs(6), || counted(&gw, "slow_reader")).await,
        "{}",
        gw.metrics().encode()
    );
    assert!(asked.elapsed() >= Duration::from_millis(400), "too early");
    while c.more().await {}
    assert!(c.1.len() < len);
}

/// One that takes a file in crumbs falls under the minimum rate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_crumbles_a_file_is_cut() {
    let d = TempDir::new("files-crumbs");
    let len = 32 * 1024 * 1024;
    std::fs::write(d.path().join("f.bin"), bytes(6, len)).expect("write");
    let limits = json!({"min_response_rate": 1_048_576, "client_write_timeout_ms": 60_000});
    let (gw, addr) = start(site(d.path(), json!({}), limits, json!({}))).await;
    download(addr, len).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"GET /f.bin HTTP/1.1\r\nHost: h.test\r\n\r\n")
        .await
        .expect("request");
    let asked = Instant::now();
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            if matches!(s.read(&mut buf).await, Ok(0) | Err(_)) {
                return;
            }
        }
    });
    assert!(
        eventually(Duration::from_secs(30), || counted(
            &gw,
            "slow_response_rate"
        ))
        .await,
        "{}",
        gw.metrics().encode()
    );
    assert!(asked.elapsed() >= Duration::from_secs(9), "too early");
    assert!(!counted(&gw, "slow_reader"));
    reader.abort();
}

/// The access log has what was sent, also of an answer that broke off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_access_log_counts_what_was_sent_of_a_file() {
    let d = TempDir::new("files-log");
    let len = 32 * 1024 * 1024;
    std::fs::write(d.path().join("f.bin"), bytes(7, len)).expect("write");
    let logs = TempDir::new("files-log-out");
    let path = logs.path().join("access.log");
    let gw = Gateway::new(None);
    let log = ployrix_gateway::access_log::AccessLog::open(&path).expect("open");
    gw.set_access_log(log);
    gw.apply(config(site(d.path(), json!({}), json!({}), json!({}))))
        .await
        .expect("valid configuration");
    let addr = gw.listener_addr("web").await.expect("listener");
    download(addr, len).await;
    let mut c = Conn::new(addr).await;
    c.ask("GET", "/f.bin", "Range: bytes=5-100004\r\n").await;
    assert_eq!(c.answer(true).await.body.len(), 100_000);
    c.ask("GET", "/f.bin", "").await;
    c.head().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(c);
    let read = || -> Vec<(u64, u64)> {
        std::fs::read_to_string(&path)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .map(|l| {
                let n = |k: &str| l[k].as_u64().expect("number");
                (n("DownstreamStatus"), n("DownstreamContentSize"))
            })
            .collect()
    };
    assert!(eventually(Duration::from_secs(5), || read().len() == 3).await);
    let lines = read();
    assert_eq!(lines[0], (200, len as u64));
    assert_eq!(lines[1], (206, 100_000));
    assert_eq!(lines[2].0, 200);
    assert!((1..len as u64).contains(&lines[2].1), "{lines:?}");
}

/// Over HTTP/2 and TLS nobody sends files but the gateway itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_arrive_over_http2_and_tls() {
    use http_body_util::{BodyExt as _, Empty};
    let _ = rustls::crypto::CryptoProvider::install_default(std::sync::Arc::unwrap_or_clone(
        ployrix_gateway::tls::provider(),
    ));
    let d = TempDir::new("files-tls");
    let certs = TempDir::new("files-tls-certs");
    let cert = self_signed(certs.path(), "h", &["h.test"]);
    let sizes = [700, 65_537, 3 * 1024 * 1024 + 5];
    for len in sizes {
        std::fs::write(d.path().join(format!("{len}")), bytes(8, len)).expect("write");
    }
    let mut cfg = site(d.path(), json!({}), json!({}), json!({}));
    cfg["listeners"][0]["protocol"] = json!("https");
    cfg["certificates"] = json!([{"name": "c", "hosts": ["h.test"],
        "cert_path": cert.cert_path, "key_path": cert.key_path}]);
    let (_gw, addr) = start(cfg).await;
    let name = rustls::pki_types::ServerName::try_from("h.test").expect("name");
    for h2 in [false, true] {
        let alpn: &[&[u8]] = if h2 { &[b"h2"] } else { &[b"http/1.1"] };
        let tcp = TcpStream::connect(addr).await.expect("connect");
        let tls = tls_connector_alpn(&[&cert], alpn)
            .connect(name.clone(), tcp)
            .await
            .expect("handshake");
        let io = hyper_util::rt::TokioIo::new(tls);
        let request = |len: usize| {
            http::Request::get(format!("https://h.test/{len}"))
                .header("host", "h.test")
                .body(Empty::<bytes::Bytes>::new())
                .expect("request")
        };
        if h2 {
            let exec = hyper_util::rt::TokioExecutor::new();
            let (mut send, conn) = hyper::client::conn::http2::handshake(exec, io)
                .await
                .expect("h2");
            tokio::spawn(conn);
            for len in sizes.into_iter().cycle().take(30) {
                let r = send.send_request(request(len)).await.expect("answer");
                let got = r.into_body().collect().await.expect("body").to_bytes();
                assert!(got == bytes(8, len), "{len} over h2");
            }
        } else {
            let (mut send, conn) = hyper::client::conn::http1::handshake(io).await.expect("h1");
            tokio::spawn(conn);
            for len in sizes.into_iter().cycle().take(30) {
                send.ready().await.expect("ready");
                let r = send.send_request(request(len)).await.expect("answer");
                let got = r.into_body().collect().await.expect("body").to_bytes();
                assert!(got == bytes(8, len), "{len} over TLS");
            }
        }
    }
}

/// Names that are asked for in vain, refused or spelled in another way get
/// the same answer however often they are asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_refused_stays_refused() {
    let d = TempDir::new("files-refused");
    for (name, body) in [
        ("index.html", "home"),
        ("a b.txt", "spaced"),
        ("app.js", "app"),
        (".env", "SECRET"),
        ("site.key", "SECRET"),
        ("dump.sql", "SECRET"),
        ("wp-config.php", "SECRET"),
    ] {
        std::fs::write(d.path().join(name), body).expect("write");
    }
    std::fs::create_dir(d.path().join("docs")).expect("mkdir");
    std::fs::write(d.path().join("docs/index.html"), "docs").expect("write");
    let fallback = json!({"fallback": "/index.html"});
    let (_gw, addr) = start(site(d.path(), fallback, json!({}), json!({}))).await;
    let mut c = Conn::new(addr).await;
    for round in 0..30 {
        for (path, status, body) in [
            ("/", 200, "home"),
            ("/not/there", 200, "home"),
            ("/app.js", 200, "app"),
            ("/a%20b.txt", 200, "spaced"),
            ("/docs/", 200, "docs"),
            ("/docs", 301, ""),
        ] {
            let a = c.get(path).await;
            assert_eq!(a.status, status, "{path}, round {round}");
            assert_eq!(
                String::from_utf8_lossy(&a.body),
                body,
                "{path}, round {round}"
            );
        }
        for (path, status) in [
            ("/.env", 404),
            ("/site.key", 404),
            ("/dump.sql", 404),
            ("/wp-config.php", 404),
            ("/%2eenv", 400),
            ("//app.js", 400),
        ] {
            let a = c.get(path).await;
            assert_eq!(a.status, status, "{path}, round {round}");
            assert!(!String::from_utf8_lossy(&a.body).contains("SECRET"));
        }
        c.ask("POST", "/app.js", "Content-Length: 0\r\n").await;
        let a = c.answer(true).await;
        assert_eq!((a.status, a.header("allow")), (405, Some("GET, HEAD")));
        c.ask("GET", "/app.js", "If-Match: \"x\"\r\nRange: bytes=9-\r\n")
            .await;
        assert_eq!(c.answer(true).await.status, 416);
    }
}

/// A file that is asked for all the time is compressed once; its answers
/// are otherwise those of one that is compressed as it goes.
#[cfg(feature = "compression")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_file_is_compressed_once() {
    use std::io::Read as _;
    let text = |seed: u64, len: usize| -> Vec<u8> {
        bytes(seed, len / 4)
            .iter()
            .flat_map(|b| [b"abcdefgh"[usize::from(b % 8)], b' ', b'x', b'\n'])
            .collect()
    };
    let gunzip = |data: &[u8]| {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(data)
            .read_to_end(&mut out)
            .expect("gzip");
        out
    };
    let d = TempDir::new("files-gzip");
    let sizes = [60_000, 400_000];
    for len in sizes {
        std::fs::write(d.path().join(format!("{len}.js")), text(1, len)).expect("write");
    }
    // Pictures are not compressed, and small files are not.
    std::fs::write(d.path().join("p.png"), text(1, 60_000)).expect("write");
    std::fs::write(d.path().join("s.js"), text(1, 800)).expect("write");
    let compress = json!({"compress": true, "response_headers": {"X-Site": "s"}});
    let (_gw, addr) = start(site(d.path(), json!({}), json!({}), compress)).await;
    let mut c = Conn::new(addr).await;
    const GZIP: &str = "Accept-Encoding: gzip\r\n";
    // A file that was just written may be written again.
    tokio::time::sleep(Duration::from_millis(3_200)).await;
    for len in sizes {
        let path = format!("/{len}.js");
        c.ask("GET", &path, GZIP).await;
        let first = c.answer(true).await;
        assert!(gunzip(&first.body) == text(1, len));
        assert_eq!(first.header("content-length"), None, "as it goes");
        let begun = Instant::now();
        let kept = loop {
            c.ask("GET", &path, GZIP).await;
            let a = c.answer(true).await;
            assert!(gunzip(&a.body) == text(1, len));
            if a.header("content-length").is_some() {
                break a;
            }
            assert!(begun.elapsed() < Duration::from_secs(20), "never kept");
        };
        for name in [
            "content-type",
            "content-encoding",
            "vary",
            "etag",
            "last-modified",
            "accept-ranges",
            "x-content-type-options",
            "x-site",
        ] {
            assert_eq!(kept.header(name), first.header(name), "{name}");
        }
        assert_eq!(kept.header("content-encoding"), Some("gzip"));
        assert!(kept.header("etag").expect("tag").starts_with("W/"));

        // The same file to those who do not want it so.
        assert!(c.get(&path).await.body == text(1, len));
        c.ask("HEAD", &path, GZIP).await;
        assert_eq!(c.answer(false).await.status, 200);
        c.ask("GET", &path, &format!("{GZIP}Range: bytes=10-19\r\n"))
            .await;
        let part = c.answer(true).await;
        assert_eq!((part.status, part.header("content-encoding")), (206, None));
        assert!(part.body == text(1, len)[10..20]);
        let tag = kept.header("etag").expect("tag").to_owned();
        c.ask("GET", &path, &format!("{GZIP}If-None-Match: {tag}\r\n"))
            .await;
        assert_eq!(c.answer(true).await.status, 304);

        // An edit shows at once here too.
        std::fs::write(d.path().join(format!("{len}.js")), text(2, len)).expect("write");
        c.ask("GET", &path, GZIP).await;
        assert!(
            gunzip(&c.answer(true).await.body) == text(2, len),
            "{len}: edit"
        );
    }
    for path in ["/p.png", "/s.js"] {
        for _ in 0..30 {
            c.ask("GET", path, GZIP).await;
            assert_eq!(c.answer(true).await.header("content-encoding"), None);
        }
    }
}

/// A browser takes every coding. While a file is compressed for each answer
/// it gets the one that costs least, and the smallest once it is kept.
#[cfg(all(feature = "brotli", feature = "zstd"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_browser_gets_the_smallest_form_of_a_kept_file() {
    use std::io::Read as _;
    let d = TempDir::new("files-browser");
    let page = |word: &str| {
        (0..3_000)
            .map(|i| format!("<li class=\"{word}\">{}</li>\n", i * 7919 % 10_007))
            .collect::<String>()
            .into_bytes()
    };
    std::fs::write(d.path().join("page.html"), page("old")).expect("write");
    let compress = json!({"compress": true});
    let (_gw, addr) = start(site(d.path(), json!({}), json!({}), compress)).await;
    let mut c = Conn::new(addr).await;
    const BROWSER: &str = "Accept-Encoding: gzip, deflate, br, zstd\r\n";
    tokio::time::sleep(Duration::from_millis(3_200)).await;
    let begun = Instant::now();
    let (mut passed, mut last) = (0, 0);
    loop {
        c.ask("GET", "/page.html", BROWSER).await;
        let a = c.answer(true).await;
        assert_eq!(a.header("vary"), Some("accept-encoding"));
        assert!(a.header("etag").expect("tag").starts_with("W/"));
        match a.header("content-encoding") {
            Some("zstd") => {
                assert_eq!(a.header("content-length"), None);
                assert!(zstd::decode_all(&a.body[..]).expect("zstd") == page("old"));
                (passed, last) = (passed + 1, a.body.len());
            }
            Some("br") => {
                assert_eq!(a.header("content-length"), Some(&*a.body.len().to_string()));
                let mut out = Vec::new();
                brotli::Decompressor::new(&a.body[..], 4096)
                    .read_to_end(&mut out)
                    .expect("brotli");
                assert!(out == page("old"));
                assert!(a.body.len() < last, "{} of {last}", a.body.len());
                break;
            }
            other => panic!("{other:?}"),
        }
        assert!(begun.elapsed() < Duration::from_secs(20), "never kept");
    }
    assert!(passed > 0);
    // An edit is another file: it starts again.
    std::fs::write(d.path().join("page.html"), page("new")).expect("write");
    c.ask("GET", "/page.html", BROWSER).await;
    let a = c.answer(true).await;
    assert_eq!(a.header("content-encoding"), Some("zstd"));
    assert!(zstd::decode_all(&a.body[..]).expect("zstd") == page("new"));
}
