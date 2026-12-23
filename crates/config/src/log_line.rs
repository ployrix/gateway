//! Process logs, one line per event.
//!
//! What a log event quotes may come from outside: an application's error
//! text (PHP's standard error), a DNS or mail provider's answer. The text
//! format writes it as it is but for terminal escapes, so a line break in it
//! would begin a line that reads like an event of its own. Here it is
//! written as `\n`. (The JSON format escapes it already.)

use std::io::{self, Write};

/// Writes each event to `W` as one line. The log formatter hands over one
/// whole event at a time, ending with its line break.
#[derive(Debug)]
pub struct OneLine<W>(pub W);

impl<W: Write> Write for OneLine<W> {
    fn write(&mut self, event: &[u8]) -> io::Result<usize> {
        let text = event.strip_suffix(b"\n").unwrap_or(event);
        if !text.iter().any(|b| matches!(b, b'\n' | b'\r')) {
            self.0.write_all(event)?;
            return Ok(event.len());
        }
        let mut line = Vec::with_capacity(event.len() + 16);
        for b in text {
            match b {
                b'\n' => line.extend_from_slice(b"\\n"),
                b'\r' => line.extend_from_slice(b"\\r"),
                b => line.push(*b),
            }
        }
        line.extend_from_slice(&event[text.len()..]);
        self.0.write_all(&line)?;
        Ok(event.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_event_is_one_line() {
        let mut out = OneLine(Vec::new());
        out.write_all(b"WARN PHP: plain\n").expect("write");
        out.write_all(b"WARN PHP: x\r\n2026-12-23 ERROR made up\n\n")
            .expect("write");
        assert_eq!(
            String::from_utf8(out.0).expect("text"),
            "WARN PHP: plain\nWARN PHP: x\\r\\n2026-12-23 ERROR made up\\n\n"
        );
    }
}
