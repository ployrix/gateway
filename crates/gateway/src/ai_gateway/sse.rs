//! A bounded reader of server-sent events (the `text/event-stream` format
//! of the HTML standard): bytes in, events out. Only `event` and `data`
//! fields are kept; comments, `id` and `retry` are ignored. No event (and
//! no line) may grow past the limit: the stream is then refused rather
//! than buffered without end.

/// One event: its type (`event:`, empty when absent) and its data lines
/// joined with `\n`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Event {
    pub event: String,
    pub data: String,
}

#[derive(Debug)]
pub struct Reader {
    max: usize,
    /// The incomplete line.
    line: Vec<u8>,
    /// The event being assembled.
    event: String,
    data: String,
    has_data: bool,
    /// The last byte was `\r` (a following `\n` belongs to it).
    after_cr: bool,
}

/// The stream broke the format or the limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TooLarge(pub usize);

impl Reader {
    pub fn new(max_event_bytes: usize) -> Self {
        Self {
            max: max_event_bytes,
            line: Vec::new(),
            event: String::new(),
            data: String::new(),
            has_data: false,
            after_cr: false,
        }
    }

    /// Feeds `bytes`; complete events are appended to `out`.
    pub fn feed(&mut self, bytes: &[u8], out: &mut Vec<Event>) -> Result<(), TooLarge> {
        for &b in bytes {
            if self.after_cr {
                self.after_cr = false;
                if b == b'\n' {
                    continue;
                }
            }
            match b {
                b'\n' | b'\r' => {
                    self.after_cr = b == b'\r';
                    let line = std::mem::take(&mut self.line);
                    self.line_done(&line, out);
                }
                _ => {
                    self.line.push(b);
                    if self.line.len() + self.data.len() > self.max {
                        return Err(TooLarge(self.max));
                    }
                }
            }
        }
        Ok(())
    }

    /// The stream ended: an event without its blank line is dispatched
    /// (some servers omit the last one).
    pub fn finish(&mut self, out: &mut Vec<Event>) {
        if !self.line.is_empty() {
            let line = std::mem::take(&mut self.line);
            self.line_done(&line, out);
        }
        self.dispatch(out);
    }

    fn line_done(&mut self, line: &[u8], out: &mut Vec<Event>) {
        if line.is_empty() {
            self.dispatch(out);
            return;
        }
        if line[0] == b':' {
            return;
        }
        let (field, value) = match line.iter().position(|&c| c == b':') {
            Some(i) => {
                let v = &line[i + 1..];
                (&line[..i], v.strip_prefix(b" ").unwrap_or(v))
            }
            None => (line, &[][..]),
        };
        let value = String::from_utf8_lossy(value);
        match field {
            b"data" => {
                if self.has_data {
                    self.data.push('\n');
                }
                self.data.push_str(&value);
                self.has_data = true;
            }
            b"event" => self.event = value.into_owned(),
            _ => {}
        }
    }

    fn dispatch(&mut self, out: &mut Vec<Event>) {
        if self.has_data {
            out.push(Event {
                event: std::mem::take(&mut self.event),
                data: std::mem::take(&mut self.data),
            });
        }
        self.event.clear();
        self.has_data = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(chunks: &[&[u8]], max: usize) -> Result<Vec<Event>, TooLarge> {
        let mut r = Reader::new(max);
        let mut out = Vec::new();
        for c in chunks {
            r.feed(c, &mut out)?;
        }
        r.finish(&mut out);
        Ok(out)
    }

    #[test]
    fn events_split_anywhere_are_reassembled() {
        let text = b"event: message_start\ndata: {\"a\":1}\n\n: comment\ndata: x\r\ndata: y\r\n\r\ndata:[DONE]\n\n";
        let whole = all(&[text], 1024).expect("ok");
        assert_eq!(
            whole,
            vec![
                Event {
                    event: "message_start".into(),
                    data: "{\"a\":1}".into()
                },
                Event {
                    event: String::new(),
                    data: "x\ny".into()
                },
                Event {
                    event: String::new(),
                    data: "[DONE]".into()
                },
            ]
        );
        // Byte by byte gives the same events.
        let bytes: Vec<&[u8]> = text.chunks(1).collect();
        assert_eq!(all(&bytes, 1024).expect("ok"), whole);
        // A last event without its blank line still counts.
        assert_eq!(all(&[b"data: tail"], 64).expect("ok")[0].data, "tail");
    }

    #[test]
    fn events_are_bounded() {
        assert_eq!(all(&[&[b'a'; 100]], 64), Err(TooLarge(64)));
        let long_event: Vec<u8> = b"data: aaaaaaaaaa\n".repeat(10);
        assert!(all(&[&long_event], 64).is_err());
        assert!(all(&[&long_event], 1024).is_ok());
    }
}
