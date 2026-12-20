//! The gateway's own HTTP/1.1 response reader against hyper's client:
//! every response the own reader accepts to its end, hyper accepts too and
//! reads as the same status, headers and body. The own reader may refuse
//! more; it never takes a response hyper would not, or reads it otherwise.
//! The first byte picks GET or HEAD; the rest is what the upstream sends.
#![no_main]
use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use libfuzzer_sys::fuzz_target;
use ployrix_gateway::http1_upstream::{Decoded, parse_response};
use std::sync::OnceLock;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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

type Read = (http::StatusCode, http::HeaderMap, Vec<u8>);

/// What the own reader makes of `data`: `None` unless it accepts the
/// whole response.
fn own_reads(data: &[u8], head_request: bool) -> Option<Read> {
    let mut buf = BytesMut::from(data);
    let mut head = parse_response(&mut buf, head_request).ok()??;
    let mut body = Vec::new();
    loop {
        match head.body.decode(&mut buf).ok()? {
            Decoded::Data(d) => body.extend_from_slice(&d),
            Decoded::End => break,
            Decoded::More => {
                head.body.end_of_stream().ok()?;
                break;
            }
        }
    }
    assert!(head.body.is_done());
    let (parts, ()) = head.response.into_parts();
    Some((parts.status, parts.headers, body))
}

async fn hyper_reads(data: &[u8], head_request: bool) -> Option<Read> {
    let (near, mut far) = tokio::io::duplex(1 << 20);
    let upstream = async {
        let mut seen = Vec::new();
        let mut byte = [0u8; 256];
        while !seen.ends_with(b"\r\n\r\n") {
            match far.read(&mut byte).await {
                Ok(0) | Err(_) => break,
                Ok(n) => seen.extend_from_slice(&byte[..n]),
            }
        }
        let _ = far.write_all(data).await;
        let _ = far.shutdown().await;
        drop(far);
    };
    let client = async {
        let (mut send, conn) = hyper::client::conn::http1::Builder::new()
            .handshake::<_, http_body_util::Empty<Bytes>>(TokioIo::new(near))
            .await
            .ok()?;
        let request = http::Request::builder()
            .method(if head_request { "HEAD" } else { "GET" })
            .uri("/")
            .header("host", "h.test")
            .body(http_body_util::Empty::new())
            .expect("request");
        let exchange = async {
            let (parts, body) = send.send_request(request).await.ok()?.into_parts();
            let body = body.collect().await.ok()?.to_bytes().to_vec();
            Some((parts.status, parts.headers, body))
        };
        tokio::pin!(exchange, conn);
        tokio::select! {
            biased;
            read = &mut exchange => read,
            _ = &mut conn => exchange.await,
        }
    };
    tokio::join!(upstream, client).1
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, data)) = data.split_first() else {
        return;
    };
    let head_request = mode & 1 == 1;
    let Some(own) = own_reads(data, head_request) else {
        return;
    };
    let Some(mut theirs) = runtime().block_on(hyper_reads(data, head_request)) else {
        panic!("the own reader accepted a response hyper refuses");
    };
    if theirs.1.contains_key(http::header::TRANSFER_ENCODING) {
        // The own reader drops a length that the coding overrides.
        theirs.1.remove(http::header::CONTENT_LENGTH);
    }
    assert_eq!(own.0, theirs.0);
    assert_eq!(own.1, theirs.1);
    assert_eq!(own.2, theirs.2);
});
