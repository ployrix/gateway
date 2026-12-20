//! A request's declared length: either the proxy refuses the framing, or
//! there is at most one `Content-Length`, it is a plain decimal number
//! with no `Transfer-Encoding` beside it, and the length the proxy acts
//! on is that number. No value is read as a length another reader would
//! take differently (`+5`, `5x`, ` 5`, `5, 5`, an overflow).
//!
//! The input is header lines, `name: value`, one a line.
#![no_main]
use http::header::{CONTENT_LENGTH, HeaderMap, HeaderName, HeaderValue, TRANSFER_ENCODING};
use libfuzzer_sys::fuzz_target;
use ployrix_gateway::proxy::request_length_judgement;

fuzz_target!(|data: &[u8]| {
    let mut headers = HeaderMap::new();
    for line in data.split(|b| *b == b'\n').take(64) {
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            continue;
        };
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        let value = value.strip_prefix(b" ").unwrap_or(value);
        if let (Ok(name), Ok(value)) = (HeaderName::from_bytes(name), HeaderValue::from_bytes(value))
        {
            headers.append(name, value);
        }
    }
    let (refused, length) = request_length_judgement(&headers);
    let declared: Vec<&HeaderValue> = headers.get_all(CONTENT_LENGTH).iter().collect();
    if declared.is_empty() {
        assert!(!refused, "no length is declared: {headers:?}");
        assert_eq!(length, None);
        return;
    }
    if refused {
        return;
    }
    // Taken: one length, digits only, nothing else that frames the body.
    assert_eq!(declared.len(), 1, "{headers:?}");
    assert!(!headers.contains_key(TRANSFER_ENCODING), "{headers:?}");
    let text = declared[0].as_bytes();
    assert!(!text.is_empty() && text.iter().all(u8::is_ascii_digit), "{headers:?}");
    // The number acted on is the number written (computed here in 128
    // bits, so an overflow cannot hide).
    let written = text
        .iter()
        .try_fold(0u128, |n, d| n.checked_mul(10)?.checked_add(u128::from(d - b'0')));
    assert_eq!(length.map(u128::from), written, "{headers:?}");
});
