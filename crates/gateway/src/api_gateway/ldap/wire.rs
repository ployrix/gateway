//! The part of LDAPv3 a sign-in needs (RFC 4511): simple bind, search and
//! StartTLS, in definite-length BER. Everything the server sends is
//! bounded ([`MAX_READ`] bytes for one sign-in) and read without
//! recursion; nothing is read ahead, so bytes put in front of the TLS
//! handshake reach the handshake, not the messages after it.

use super::super::outbound::Io;
use ployrix_gateway_config::ldap::{Filter, Part, Value};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use zeroize::Zeroizing;

/// Bytes read from a server during one sign-in.
pub const MAX_READ: usize = 1024 * 1024;

const INTEGER: u8 = 0x02;
const BOOLEAN: u8 = 0x01;
const OCTETS: u8 = 0x04;
const ENUMERATED: u8 = 0x0a;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;

const BIND_REQUEST: u8 = 0x60;
const BIND_RESPONSE: u8 = 0x61;
const UNBIND_REQUEST: u8 = 0x42;
const SEARCH_REQUEST: u8 = 0x63;
const SEARCH_ENTRY: u8 = 0x64;
const SEARCH_DONE: u8 = 0x65;
const SEARCH_REFERENCE: u8 = 0x73;
const EXTENDED_REQUEST: u8 = 0x77;
const EXTENDED_RESPONSE: u8 = 0x78;

const START_TLS: &[u8] = b"1.3.6.1.4.1.1466.20037";

/// The result codes that are told apart.
pub const SUCCESS: i64 = 0;
pub const SIZE_LIMIT_EXCEEDED: i64 = 4;
pub const NO_SUCH_OBJECT: i64 = 32;
pub const INVALID_CREDENTIALS: i64 = 49;

/// What a server sent was not LDAP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

impl From<Malformed> for String {
    fn from(_: Malformed) -> Self {
        "the answer is not LDAP".into()
    }
}

/// Elements one after the other.
struct Elements<'a>(&'a [u8]);

impl<'a> Elements<'a> {
    fn next(&mut self) -> Result<(u8, &'a [u8]), Malformed> {
        let (&tag, rest) = self.0.split_first().ok_or(Malformed)?;
        // A tag of more than one byte is in no message.
        if tag & 0x1f == 0x1f {
            return Err(Malformed);
        }
        let (&first, rest) = rest.split_first().ok_or(Malformed)?;
        let (len, rest) = match length_bytes(first)? {
            0 => (usize::from(first), rest),
            n => {
                let (l, rest) = rest.split_at_checked(n).ok_or(Malformed)?;
                (length(l), rest)
            }
        };
        let (content, rest) = rest.split_at_checked(len).ok_or(Malformed)?;
        self.0 = rest;
        Ok((tag, content))
    }

    fn take(&mut self, tag: u8) -> Result<&'a [u8], Malformed> {
        match self.next()? {
            (t, c) if t == tag => Ok(c),
            _ => Err(Malformed),
        }
    }
}

/// How many bytes of length follow the first (0: it is the length).
fn length_bytes(first: u8) -> Result<usize, Malformed> {
    match first {
        0..=0x7f => Ok(0),
        // 0x80 is the indefinite form, which LDAP does not use.
        0x81..=0x84 => Ok(usize::from(first & 0x7f)),
        _ => Err(Malformed),
    }
}

fn length(bytes: &[u8]) -> usize {
    bytes.iter().fold(0usize, |n, b| (n << 8) | usize::from(*b))
}

fn integer(b: &[u8]) -> Result<i64, Malformed> {
    if b.is_empty() || b.len() > 4 {
        return Err(Malformed);
    }
    let start = if b[0] & 0x80 == 0 { 0i64 } else { -1 };
    Ok(b.iter().fold(start, |n, b| (n << 8) | i64::from(*b)))
}

fn put(out: &mut Vec<u8>, tag: u8, content: &[u8]) {
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let b = (len as u32).to_be_bytes();
        let skip = b.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (b.len() - skip) as u8);
        out.extend_from_slice(&b[skip..]);
    }
    out.extend_from_slice(content);
}

fn put_integer(out: &mut Vec<u8>, tag: u8, n: u32) {
    let b = n.to_be_bytes();
    let skip = b.iter().take_while(|b| **b == 0).count().min(3);
    let mut content = Vec::with_capacity(5);
    if b[skip] & 0x80 != 0 {
        content.push(0);
    }
    content.extend_from_slice(&b[skip..]);
    put(out, tag, &content);
}

/// What the placeholders of a filter stand for.
#[derive(Clone, Copy)]
pub struct Names<'a> {
    pub user: &'a str,
    pub dn: &'a str,
}

impl Names<'_> {
    fn fill(&self, v: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        for p in v {
            out.extend_from_slice(match p {
                Part::Text(t) => t,
                Part::User => self.user.as_bytes(),
                Part::Dn => self.dn.as_bytes(),
            });
        }
        out
    }
}

/// The filter as it is sent: names are values of their own length in it,
/// whatever characters they have.
pub(super) fn put_filter(out: &mut Vec<u8>, f: &Filter, names: Names<'_>) {
    let mut c = Vec::new();
    let pair = |c: &mut Vec<u8>, a: &str, v: &Value| {
        put(c, OCTETS, a.as_bytes());
        put(c, OCTETS, &names.fill(v));
    };
    let tag = match f {
        Filter::And(l) | Filter::Or(l) => {
            for f in l {
                put_filter(&mut c, f, names);
            }
            if matches!(f, Filter::And(_)) {
                0xa0
            } else {
                0xa1
            }
        }
        Filter::Not(f) => {
            put_filter(&mut c, f, names);
            0xa2
        }
        Filter::Equal(a, v) => {
            pair(&mut c, a, v);
            0xa3
        }
        Filter::Substrings(a, first, middle, last) => {
            put(&mut c, OCTETS, a.as_bytes());
            let mut parts = Vec::new();
            for (tag, v) in first
                .iter()
                .map(|v| (0x80, v))
                .chain(middle.iter().map(|v| (0x81, v)))
                .chain(last.iter().map(|v| (0x82, v)))
            {
                put(&mut parts, tag, &names.fill(v));
            }
            put(&mut c, SEQUENCE, &parts);
            0xa4
        }
        Filter::AtLeast(a, v) => {
            pair(&mut c, a, v);
            0xa5
        }
        Filter::AtMost(a, v) => {
            pair(&mut c, a, v);
            0xa6
        }
        Filter::Present(a) => {
            c.extend_from_slice(a.as_bytes());
            0x87
        }
        Filter::Approx(a, v) => {
            pair(&mut c, a, v);
            0xa8
        }
        Filter::Extensible {
            attribute,
            rule,
            value,
            dn_attributes,
        } => {
            if let Some(r) = rule {
                put(&mut c, 0x81, r.as_bytes());
            }
            if let Some(a) = attribute {
                put(&mut c, 0x82, a.as_bytes());
            }
            put(&mut c, 0x83, &names.fill(value));
            if *dn_attributes {
                put(&mut c, 0x84, &[0xff]);
            }
            0xa9
        }
    };
    put(out, tag, &c);
}

/// How an operation ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub code: i64,
    /// The server's explanation, without control characters.
    pub message: String,
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "result {}", self.code)?;
        if !self.message.is_empty() {
            write!(f, ": {}", self.message)?;
        }
        Ok(())
    }
}

fn outcome(op: &[u8]) -> Result<Outcome, Malformed> {
    let mut e = Elements(op);
    let code = integer(e.take(ENUMERATED)?)?;
    e.take(OCTETS)?;
    let message = String::from_utf8_lossy(e.take(OCTETS)?)
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    Ok(Outcome { code, message })
}

/// An entry of a search.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Entry {
    pub dn: String,
    pub attributes: Vec<(String, Vec<Vec<u8>>)>,
}

impl Entry {
    /// The text values of attribute `name`, its options (`;range=0-1499`)
    /// aside.
    pub fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.attributes
            .iter()
            .filter(move |(a, _)| {
                a.eq_ignore_ascii_case(name)
                    || a.split_once(';')
                        .is_some_and(|(a, _)| a.eq_ignore_ascii_case(name))
            })
            .flat_map(|(_, v)| v)
            .filter_map(|v| std::str::from_utf8(v).ok())
    }
}

fn entry(op: &[u8]) -> Result<Entry, Malformed> {
    let mut e = Elements(op);
    let text = |b: &[u8]| String::from_utf8(b.to_vec()).map_err(|_| Malformed);
    let dn = text(e.take(OCTETS)?)?;
    let mut list = Elements(e.take(SEQUENCE)?);
    let mut attributes = Vec::new();
    while !list.0.is_empty() {
        let mut a = Elements(list.take(SEQUENCE)?);
        let name = text(a.take(OCTETS)?)?;
        let mut set = Elements(a.take(SET)?);
        let mut values = Vec::new();
        while !set.0.is_empty() {
            values.push(set.take(OCTETS)?.to_vec());
        }
        attributes.push((name, values));
    }
    Ok(Entry { dn, attributes })
}

/// A message: its number, and the operation's tag and content.
fn message(body: &[u8]) -> Result<(i64, u8, &[u8]), Malformed> {
    let mut e = Elements(body);
    let id = integer(e.take(INTEGER)?)?;
    let (tag, op) = e.next()?;
    Ok((id, tag, op))
}

/// Reads whatever a server may send (fuzzing).
pub fn read_anything(body: &[u8]) {
    if let Ok((_, _, op)) = message(body) {
        let _ = outcome(op);
        if let Ok(e) = entry(op) {
            let _ = e.values("memberOf").count();
        }
    }
}

/// Where in the tree a search looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// The entry itself.
    Base = 0,
    /// It and everything below it.
    Subtree = 2,
}

/// What is searched.
pub struct Query<'a> {
    pub base: &'a str,
    pub scope: Scope,
    pub filter: &'a Filter,
    pub names: Names<'a>,
    pub attributes: &'a [&'a str],
    /// Entries asked for at most.
    pub limit: u32,
}

/// An open connection.
pub struct Conn {
    io: Box<dyn Io>,
    last_id: u32,
    left: usize,
}

impl Conn {
    pub fn new(io: Box<dyn Io>) -> Self {
        Self {
            io,
            last_id: 0,
            left: MAX_READ,
        }
    }

    async fn send(&mut self, op_tag: u8, op: &[u8]) -> Result<i64, String> {
        self.last_id += 1;
        // Both may hold the password.
        let mut m = Zeroizing::new(Vec::with_capacity(op.len() + 16));
        put_integer(&mut m, INTEGER, self.last_id);
        put(&mut m, op_tag, op);
        let mut out = Zeroizing::new(Vec::with_capacity(m.len() + 8));
        put(&mut out, SEQUENCE, &m);
        let broken = |e| format!("the connection broke: {e}");
        self.io.write_all(&out).await.map_err(broken)?;
        self.io.flush().await.map_err(broken)?;
        Ok(i64::from(self.last_id))
    }

    /// The next message, which must answer `id`.
    async fn receive(&mut self, id: i64) -> Result<(u8, Vec<u8>), String> {
        let broken = |e| format!("the connection broke: {e}");
        let mut head = [0u8; 2];
        self.io.read_exact(&mut head).await.map_err(broken)?;
        if head[0] != SEQUENCE {
            return Err(Malformed.into());
        }
        let n = length_bytes(head[1])?;
        let len = if n == 0 {
            usize::from(head[1])
        } else {
            let mut l = [0u8; 4];
            self.io.read_exact(&mut l[..n]).await.map_err(broken)?;
            length(&l[..n])
        };
        self.left = self
            .left
            .checked_sub(len)
            .ok_or("the answer is larger than 1 MiB")?;
        let mut body = vec![0u8; len];
        self.io.read_exact(&mut body).await.map_err(broken)?;
        let (got, tag, op) = message(&body)?;
        if got == 0 {
            // Unsolicited: only the notice of disconnection exists.
            let why = outcome(op).map(|o| o.to_string()).unwrap_or_default();
            return Err(format!("the server closed the connection: {why}"));
        }
        if got != id {
            return Err("the server answered another question".into());
        }
        Ok((tag, op.to_vec()))
    }

    async fn answer(&mut self, id: i64, tag: u8) -> Result<Outcome, String> {
        let (got, op) = self.receive(id).await?;
        if got == tag {
            Ok(outcome(&op)?)
        } else {
            Err(Malformed.into())
        }
    }

    /// Asks for TLS; the caller then does the handshake on what
    /// [`Conn::into_inner`] returns.
    pub async fn start_tls(&mut self) -> Result<(), String> {
        let mut op = Vec::new();
        put(&mut op, 0x80, START_TLS);
        let id = self.send(EXTENDED_REQUEST, &op).await?;
        let o = self.answer(id, EXTENDED_RESPONSE).await?;
        if o.code == SUCCESS {
            Ok(())
        } else {
            Err(format!("the server refused StartTLS ({o})"))
        }
    }

    pub fn into_inner(self) -> Box<dyn Io> {
        self.io
    }

    /// A simple bind. An empty password is never sent: servers answer it
    /// with success for any name (RFC 4513 §5.1.2).
    pub async fn bind(&mut self, name: &str, password: &str) -> Result<Outcome, String> {
        if name.is_empty() || password.is_empty() {
            return Ok(Outcome {
                code: INVALID_CREDENTIALS,
                message: String::new(),
            });
        }
        let mut op = Zeroizing::new(Vec::with_capacity(name.len() + password.len() + 16));
        put_integer(&mut op, INTEGER, 3);
        put(&mut op, OCTETS, name.as_bytes());
        put(&mut op, 0x80, password.as_bytes());
        let id = self.send(BIND_REQUEST, &op).await?;
        self.answer(id, BIND_RESPONSE).await
    }

    /// The entries found and how the search ended; referrals to other
    /// servers are not followed.
    pub async fn search(&mut self, q: &Query<'_>) -> Result<(Vec<Entry>, Outcome), String> {
        let mut op = Vec::new();
        put(&mut op, OCTETS, q.base.as_bytes());
        put(&mut op, ENUMERATED, &[q.scope as u8]);
        put(&mut op, ENUMERATED, &[0]); // aliases are not followed
        put_integer(&mut op, INTEGER, q.limit);
        put_integer(&mut op, INTEGER, 30);
        put(&mut op, BOOLEAN, &[0]);
        put_filter(&mut op, q.filter, q.names);
        let mut wanted = Vec::new();
        for a in q.attributes {
            put(&mut wanted, OCTETS, a.as_bytes());
        }
        put(&mut op, SEQUENCE, &wanted);
        let id = self.send(SEARCH_REQUEST, &op).await?;
        let mut found = Vec::new();
        loop {
            match self.receive(id).await? {
                (SEARCH_ENTRY, op) => found.push(entry(&op)?),
                (SEARCH_REFERENCE, _) => {}
                (SEARCH_DONE, op) => return Ok((found, outcome(&op)?)),
                _ => return Err(Malformed.into()),
            }
        }
    }

    /// Says goodbye; the connection is closed by dropping it.
    pub async fn unbind(mut self) {
        if self.send(UNBIND_REQUEST, &[]).await.is_ok() {
            let _ = self.io.shutdown().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(s: &str, user: &str) -> Vec<u8> {
        let f = Filter::parse(s, true).expect("a filter");
        let mut out = Vec::new();
        put_filter(
            &mut out,
            &f,
            Names {
                user,
                dn: "uid=a,dc=x",
            },
        );
        out
    }

    /// RFC 4511 §4.5.1.7: tags of the choices, and lengths.
    #[test]
    fn filters_are_encoded_as_the_standard_says() {
        assert_eq!(
            filter("(uid={user})", "ali"),
            b"\xa3\x0a\x04\x03uid\x04\x03ali"
        );
        assert_eq!(filter("(cn=*)", ""), b"\x87\x02cn");
        assert_eq!(
            filter("(!(&(a=b)(c>=d)))", ""),
            b"\xa2\x12\xa0\x10\xa3\x06\x04\x01a\x04\x01b\xa5\x06\x04\x01c\x04\x01d"
        );
        assert_eq!(
            filter("(cn=a*b*c)", ""),
            b"\xa4\x0f\x04\x02cn\x30\x09\x80\x01a\x81\x01b\x82\x01c"
        );
        assert_eq!(
            filter("(m:1.2:={dn})", ""),
            b"\xa9\x14\x81\x031.2\x82\x01m\x83\x0auid=a,dc=x"
        );
    }

    #[test]
    fn a_name_cannot_change_the_filter() {
        for name in ["*", "a)(uid=*", "\\2a", "x)(|(uid=*", "ali*"] {
            let got = filter("(&(uid={user})(ok=1))", name);
            let mut want = Vec::new();
            let mut both = Vec::new();
            let mut eq = Vec::new();
            put(&mut eq, OCTETS, b"uid");
            put(&mut eq, OCTETS, name.as_bytes());
            put(&mut both, 0xa3, &eq);
            both.extend_from_slice(b"\xa3\x07\x04\x02ok\x04\x011");
            put(&mut want, 0xa0, &both);
            assert_eq!(got, want, "{name}");
        }
    }

    #[test]
    fn lengths_and_numbers_are_read_both_ways() {
        for n in [0usize, 1, 127, 128, 255, 256, 65_535, 65_536] {
            let content = vec![7u8; n];
            let mut out = Vec::new();
            put(&mut out, OCTETS, &content);
            let mut e = Elements(&out);
            assert_eq!(e.take(OCTETS), Ok(&content[..]));
            assert!(e.0.is_empty());
        }
        for n in [0u32, 1, 127, 128, 255, 256, 32_768, 70_000, i32::MAX as u32] {
            let mut out = Vec::new();
            put_integer(&mut out, INTEGER, n);
            assert_eq!(integer(&out[2..]), Ok(i64::from(n)));
        }
        assert_eq!(integer(&[0xff]), Ok(-1));
        // Active Directory always sends four bytes of length.
        let mut e = Elements(b"\x04\x84\x00\x00\x00\x01a");
        assert_eq!(e.take(OCTETS), Ok(&b"a"[..]));
    }

    #[test]
    fn broken_answers_are_errors() {
        for bad in [
            &b""[..],
            b"\x04",
            b"\x04\x05abc",
            b"\x04\x80abc\x00\x00",
            b"\x04\x85\x00\x00\x00\x00\x01a",
            b"\x04\x84\xff\xff\xff\xffa",
            b"\x1f\x81\x01\x00",
        ] {
            assert_eq!(Elements(bad).next(), Err(Malformed), "{bad:?}");
        }
        assert_eq!(outcome(b"\x0a\x01\x31\x04\x00"), Err(Malformed));
        assert_eq!(entry(b"\x04\x01\xff\x30\x00"), Err(Malformed));
        assert_eq!(integer(b"\x01\x02\x03\x04\x05"), Err(Malformed));
    }

    #[test]
    fn values_are_found_whatever_the_options() {
        let e = Entry {
            dn: "x".into(),
            attributes: vec![
                (
                    "memberOf;range=0-1".into(),
                    vec![b"a".to_vec(), b"b".to_vec()],
                ),
                ("memberOfOther".into(), vec![b"c".to_vec()]),
                ("photo".into(), vec![vec![0xff]]),
            ],
        };
        assert_eq!(e.values("memberof").collect::<Vec<_>>(), ["a", "b"]);
        assert_eq!(e.values("photo").count(), 0);
    }
}
