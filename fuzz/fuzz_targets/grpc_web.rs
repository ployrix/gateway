//! gRPC-Web: base64 is read the same however it is cut into pieces, and
//! never as more than it holds; what one encoder writes comes back. The
//! last message holds each trailer on a line of its own, so no value can
//! add one.
//! First byte: the length of the pieces.
#![no_main]
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use libfuzzer_sys::fuzz_target;
use ployrix_gateway::grpc_web::{decoded, last_message};

fuzz_target!(|data: &[u8]| {
    let Some((step, data)) = data.split_first() else {
        return;
    };
    let step = usize::from(*step).max(1);
    let whole = decoded([data]);
    assert_eq!(decoded(data.chunks(step)), whole);
    if let Some(out) = whole {
        assert!(out.len() <= data.len() / 4 * 3);
    }
    let text: String = data.chunks(step).map(|c| STANDARD.encode(c)).collect();
    assert_eq!(decoded(text.as_bytes().chunks(step)).as_deref(), Some(data));

    let mut trailers = HeaderMap::new();
    for line in data.split(|b| *b == b'\n').take(64) {
        let mut parts = line.splitn(2, |b| *b == b':');
        let (name, value) = (parts.next().unwrap_or(b""), parts.next().unwrap_or(b""));
        if let (Ok(n), Ok(v)) = (HeaderName::from_bytes(name), HeaderValue::from_bytes(value)) {
            trailers.append(n, v);
        }
    }
    let m = last_message(&trailers);
    assert_eq!(m[0], 0x80);
    let len = u32::from_be_bytes([m[1], m[2], m[3], m[4]]) as usize;
    assert_eq!(len, m.len() - 5);
    let lines = m[5..].windows(2).filter(|w| w == b"\r\n").count();
    assert_eq!(lines, trailers.len());
});
