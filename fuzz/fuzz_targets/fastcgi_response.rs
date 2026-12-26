//! PHP-FPM's answer: records never panic, never claim more than the input
//! holds, and a CGI header block parses to a final status with no framing
//! headers.
#![no_main]
use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use ployrix_gateway::fastcgi::{MAX_RECORD, REQUEST_ID, Record, parse};
use ployrix_gateway::php::parse_cgi_head;

fuzz_target!(|data: &[u8]| {
    let split = data.first().map_or(0, |b| usize::from(*b)).min(data.len());
    let (head, records) = data.split_at(split);
    if let Some((code, h)) = parse_cgi_head(head) {
        assert!(!code.is_informational());
        for name in ["content-length", "transfer-encoding", "connection"] {
            assert!(!h.contains_key(name));
        }
    }
    let mut buf = BytesMut::from(records);
    let mut consumed = 0usize;
    loop {
        let before = buf.len();
        match parse(&mut buf, REQUEST_ID) {
            Ok(Some(r)) => {
                let used = before - buf.len();
                assert!(used >= 8 && used <= MAX_RECORD);
                consumed += used;
                if let Record::Stdout(d) | Record::Stderr(d) = r {
                    assert!(d.len() <= 65_535);
                }
            }
            Ok(None) | Err(_) => break,
        }
    }
    assert!(consumed <= records.len());
});
