//! Connections that end while something is still being sent. A client that
//! is still sending when its answer is complete gets all of the answer: the
//! gateway closes its own side, then reads what still comes instead of
//! resetting the connection. An application that hangs up is heard to the
//! end, and no further.

mod common;

use common::*;
use ployrix_gateway::Gateway;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const ANSWER: usize = 1 << 20;
const UPLOAD: usize = 20_000_000;

/// Answers each request with [`ANSWER`] bytes once its head is there, and
/// reads the rest of what is sent afterwards.
async fn app() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = vec![0; 65_536];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(n @ 1..) => head.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
                let mut answer =
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {ANSWER}\r\n\r\n").into_bytes();
                answer.resize(answer.len() + ANSWER, b'x');
                if s.write_all(&answer).await.is_err() {
                    return;
                }
                while let Ok(1..) = s.read(&mut buf).await {}
            });
        }
    });
    addr
}

async fn gateway() -> (Arc<Gateway>, SocketAddr) {
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "limits": {"max_request_body_bytes": 1_000_000_000},
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": app().await.to_string()}]}],
        "routes": [
            {"id": "app", "tenant": "t", "listeners": ["web"], "hosts": ["app.test"],
             "action": {"type": "forward", "upstream": "u"}},
            {"id": "door", "tenant": "t", "listeners": ["web"], "hosts": ["door.test"],
             "action": {"type": "respond", "status": 403}}]
    })))
    .await
    .expect("apply");
    let addr = gw.listener_addr("web").await.expect("addr");
    (gw, addr)
}

/// Sends `head`, then `body` bytes, and reads only after that. The status
/// and how long the body of the answer was.
async fn send_and_read<S>(mut s: S, head: &str, body: usize) -> std::io::Result<(String, usize)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    s.write_all(head.as_bytes()).await?;
    let (mut r, mut w) = tokio::io::split(s);
    let sent = tokio::spawn(async move {
        let piece = vec![b'y'; 65_536];
        let mut left = body;
        while left > 0 {
            let n = left.min(piece.len());
            w.write_all(&piece[..n]).await?;
            left -= n;
        }
        w.flush().await?;
        Ok::<_, std::io::Error>(w)
    });
    // An answer this long does not fit into the buffers in between: it is
    // read while the upload goes on, slowly at first.
    let mut got = Vec::new();
    let mut buf = vec![0; 16_384];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
        if got.len() < 400_000 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
    let _w = sent.await.expect("sender")?;
    let end = got
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a whole head");
    let head = String::from_utf8_lossy(&got[..end]).into_owned();
    let status = head.split(' ').nth(1).unwrap_or("").to_owned();
    Ok((status, got.len() - end - 4))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_early_answer_arrives_whole_while_the_upload_goes_on() {
    let (_gw, addr) = gateway().await;
    for round in 0..10 {
        let s = TcpStream::connect(addr).await.expect("connect");
        let head =
            format!("POST /up HTTP/1.1\r\nHost: app.test\r\nContent-Length: {UPLOAD}\r\n\r\n");
        let got = send_and_read(s, &head, UPLOAD).await;
        assert_eq!(
            got.expect("no reset"),
            ("200".into(), ANSWER),
            "round {round}"
        );
    }
    // The gateway's own short answers too, and a request it cannot read.
    for round in 0..10 {
        let s = TcpStream::connect(addr).await.expect("connect");
        let head =
            format!("POST /up HTTP/1.1\r\nHost: door.test\r\nContent-Length: {UPLOAD}\r\n\r\n");
        let (status, body) = send_and_read(s, &head, UPLOAD).await.expect("no reset");
        assert_eq!(status, "403", "round {round}");
        assert!(body > 0);
        let s = TcpStream::connect(addr).await.expect("connect");
        let head = "GET / HTTP/1.1\r\nHost: app.test\r\nX-Long: ";
        let (status, body) = send_and_read(s, head, 3_000_000).await.expect("no reset");
        assert_eq!(status, "431", "round {round}");
        assert!(body > 0);
    }
}

/// Nobody holds a connection this way: a client that neither sends nor
/// closes is left after a pause, and at once when the gateway stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_goes_silent_is_left_soon() {
    let (gw, addr) = gateway().await;
    let ask = || async move {
        let mut s = TcpStream::connect(addr).await.expect("connect");
        s.write_all(b"POST / HTTP/1.1\r\nHost: door.test\r\nContent-Length: 5000000\r\n\r\nabc")
            .await
            .expect("send");
        let mut got = Vec::new();
        s.read_to_end(&mut got)
            .await
            .expect("the answer, then the end");
        assert!(got.starts_with(b"HTTP/1.1 403 "));
        s
    };
    // What is sent to a socket that is gone comes back as a reset.
    let gone_after = |mut s: TcpStream, wait: Duration| async move {
        tokio::time::sleep(wait).await;
        let _ = s.write_all(b"x").await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        s.write_all(b"x").await.is_err()
    };
    let (early, late) = (ask().await, ask().await);
    let (early, late) = tokio::join!(
        gone_after(early, Duration::from_secs(3)),
        gone_after(late, Duration::from_secs(6)),
    );
    assert!(!early, "still listened to after 3 s");
    assert!(late, "left after 6 s");
    let _s = ask().await;
    let began = Instant::now();
    assert!(gw.drain(Duration::from_secs(10)).await, "drained in time");
    assert!(
        began.elapsed() < Duration::from_secs(3),
        "{:?}",
        began.elapsed()
    );
}

/// A gateway in front of `app`, which has a listener of its own.
async fn in_front_of(app: SocketAddr) -> (Arc<Gateway>, SocketAddr) {
    let gw = Gateway::new(None);
    gw.apply(config(json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "limits": {"max_request_body_bytes": 1_000_000_000},
        "upstreams": [{"id": "u", "tenant": "t", "targets": [{"address": app.to_string()}]}],
        "routes": [{"id": "app", "tenant": "t", "listeners": ["web"], "hosts": ["app.test"],
                    "action": {"type": "forward", "upstream": "u"}}]
    })))
    .await
    .expect("apply");
    let addr = gw.listener_addr("web").await.expect("addr");
    (gw, addr)
}

/// Reads up to the end of a head, no further.
async fn read_head(s: &mut TcpStream) -> Option<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0; 1];
        match s.read(&mut byte).await {
            Ok(1..) => head.extend_from_slice(&byte),
            _ => return None,
        }
    }
    Some(String::from_utf8_lossy(&head).into_owned())
}

/// Opens a tunnel to an application that sends `flood` bytes, if it can,
/// and is gone 300 ms later; says how long a client that only ever sends
/// is still listened to.
async fn tunnel_without_its_application(flood: usize) -> Duration {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let app = l.local_addr().expect("addr");
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.expect("accept");
        read_head(&mut s).await.expect("head");
        s.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .await
        .expect("answer");
        let (mut r, mut w) = s.split();
        let work = async {
            let mut buf = [0; 1024];
            let send = async {
                let _ = w.write_all(&vec![b'z'; flood]).await;
                std::future::pending::<()>().await;
            };
            let take = async { while let Ok(1..) = r.read(&mut buf).await {} };
            tokio::join!(send, take);
        };
        let _ = tokio::time::timeout(Duration::from_millis(300), work).await;
    });
    let (_gw, addr) = in_front_of(app).await;
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(
        b"GET /ws HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
    )
    .await
    .expect("ask");
    let head = read_head(&mut s).await.expect("answer");
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(5) && s.write_all(b"message").await.is_ok() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    began.elapsed()
}

/// A tunnel whose application is gone ends, also for a client that only
/// ever sends: nobody takes what it sends any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tunnel_ends_with_its_application() {
    let took = tunnel_without_its_application(0).await;
    assert!(took < Duration::from_secs(3), "still taken");
}

/// The same when that client has not taken what the application had sent:
/// the gateway then never gets to read the end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tunnel_that_is_full_ends_with_its_application() {
    let took = tunnel_without_its_application(100_000_000).await;
    assert!(took < Duration::from_secs(3), "still taken");
}

/// An answer without a length ends with its connection. When that breaks
/// instead, the client must see it: what it got would pass for all of it.
/// It reads late here, so the gateway first meets the break as it sends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_breaks_off_during_the_upload_does_not_look_whole() {
    // More than all the buffers on its way hold.
    const SENT: usize = 100_000_000;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let app = l.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                if read_head(&mut s).await.is_none() {
                    return;
                }
                let mut answer = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
                answer.resize(answer.len() + SENT, b'x');
                // Dies in the middle of it, the upload unread: a reset.
                let _ =
                    tokio::time::timeout(Duration::from_millis(300), s.write_all(&answer)).await;
            });
        }
    });
    let (_gw, addr) = in_front_of(app).await;
    for (round, late) in [600, 0, 600, 0, 600, 0].into_iter().enumerate() {
        let mut s = TcpStream::connect(addr).await.expect("connect");
        let head =
            format!("POST /up HTTP/1.1\r\nHost: app.test\r\nContent-Length: {UPLOAD}\r\n\r\n");
        s.write_all(head.as_bytes()).await.expect("send");
        let (mut r, mut w) = s.into_split();
        let sender = tokio::spawn(async move {
            let piece = vec![b'y'; 65_536];
            while w.write_all(&piece).await.is_ok() {}
        });
        tokio::time::sleep(Duration::from_millis(late)).await;
        let mut got = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), r.read_to_end(&mut got)).await;
        sender.abort();
        assert!(
            !got.ends_with(b"\r\n0\r\n\r\n"),
            "round {round}: {} bytes look like the whole answer",
            got.len()
        );
    }
}

/// An application that answers an upload with a few lines and closes, the
/// upload unread, resets the connection. Its answer is there all the same:
/// the gateway reads it although it can no longer send. (Other systems throw
/// away what was received before a reset.)
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_short_refusal_arrives_though_the_application_hangs_up() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let app = l.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                if read_head(&mut s).await.is_none() {
                    return;
                }
                let _ = s
                    .write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 5\r\n\r\nlarge")
                    .await;
            });
        }
    });
    let (_gw, addr) = in_front_of(app).await;
    for round in 0..30 {
        let s = TcpStream::connect(addr).await.expect("connect");
        let head =
            format!("POST /up HTTP/1.1\r\nHost: app.test\r\nContent-Length: {UPLOAD}\r\n\r\n");
        let got = send_and_read(s, &head, UPLOAD).await.expect("no reset");
        assert_eq!(got, ("413".into(), 5), "round {round}");
    }
}
