//! The gateway's own HTTP/1.1 request parser against hyper's server: every
//! request the own parser takes, hyper reads as the same request (method,
//! target, headers, body), so the two never disagree on where a message
//! ends or what it says. What the own parser declines is hyper's anyway.
#![no_main]
use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use libfuzzer_sys::fuzz_target;
use std::sync::{Arc, Mutex, OnceLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Seen = (http::Method, String, http::HeaderMap, Bytes);

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        std::panic::set_hook(Box::new(|info| {
            eprintln!("{info}");
            std::process::abort();
        }));
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
    })
}

/// The first request hyper's server reads from `data`.
async fn hyper_reads(data: &[u8]) -> Option<Seen> {
    let (mut near, far) = tokio::io::duplex(1 << 20);
    let seen: Arc<Mutex<Option<Seen>>> = Arc::default();
    let record = seen.clone();
    let service = hyper::service::service_fn(move |req: http::Request<hyper::body::Incoming>| {
        let record = record.clone();
        async move {
            let (parts, body) = req.into_parts();
            if let Ok(body) = body.collect().await {
                let mut slot = record.lock().expect("lock");
                if slot.is_none() {
                    *slot = Some((
                        parts.method,
                        parts.uri.to_string(),
                        parts.headers,
                        body.to_bytes(),
                    ));
                }
            }
            Ok::<_, std::convert::Infallible>(http::Response::new(http_body_util::Empty::<Bytes>::new()))
        }
    });
    let serve = hyper::server::conn::http1::Builder::new()
        .max_headers(100)
        .serve_connection(TokioIo::new(far), service);
    // The answer is waited for before the stream ends: hyper drops a
    // request whose client has already gone.
    let feed = async {
        let _ = near.write_all(data).await;
        let mut sink = [0u8; 1024];
        let _ = near.read(&mut sink).await;
        drop(near);
    };
    let _ = tokio::join!(serve, feed);
    seen.lock().expect("lock").take()
}

fuzz_target!(|data: &[u8]| {
    let mut buf = BytesMut::from(data);
    let Some((own, close)) = ployrix_gateway::http1_server::parse_simple(&mut buf, 100) else {
        assert_eq!(&buf[..], data, "a declined request leaves the bytes as they were");
        return;
    };
    let taken = data.len() - buf.len();
    assert_eq!(&buf[..], &data[taken..], "the rest is the rest");
    let theirs = runtime()
        .block_on(hyper_reads(data))
        .expect("hyper reads what the own parser took");
    assert_eq!(
        close,
        theirs.2.get("connection").is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"close")),
        "closed when, and only when, the client asks for it"
    );
    assert_eq!(own.method(), theirs.0);
    assert_eq!(own.uri().to_string(), theirs.1);
    assert_eq!(own.headers(), &theirs.2);
    assert_eq!(own.body(), &theirs.3);
});
