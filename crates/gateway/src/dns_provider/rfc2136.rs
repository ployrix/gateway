//! Any name server that takes DNS UPDATE (RFC 2136) signed with a TSIG
//! key (RFC 8945): BIND, Knot, PowerDNS, and others.
//!
//! Over TCP only. Every message is signed, and an answer counts only with
//! a valid signature: without the key nobody on the way can change the
//! update or say that it worked.

use super::Op;
use base64::Engine as _;
use ployrix_gateway_config::DnsProvider;
use ring::hmac;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const TTL: u32 = 60;
/// Seconds the two clocks may be apart.
const FUDGE: u16 = 300;
const TIMEOUT: Duration = Duration::from_secs(20);

const CNAME: u16 = 5;
const SOA: u16 = 6;
const TXT: u16 = 16;
const TSIG: u16 = 250;
const IN: u16 = 1;
const NONE: u16 = 254;
const ANY: u16 = 255;
const UPDATE: u8 = 5;

const NOTAUTH: u8 = 9;
const BADTIME: u16 = 18;

/// `name`: lower case, without the trailing dot.
pub(super) async fn run(p: &DnsProvider, name: &str, value: &str, op: Op) -> Result<(), String> {
    let text = crate::tls::read_credential_file_async(&p.api_token_file)
        .await
        .map_err(|e| format!("TSIG key file: {e}"))?;
    let key = Key::parse(&text)?;
    let server = p.server.as_deref().unwrap_or_default();
    let (host, port) = ployrix_gateway_config::dns_server(server)
        .ok_or("acme.dns_provider.server is not a name server")?;
    let zones = super::candidates(p, name)?;
    // The server knows its zones: the longest it takes the update for.
    let mut refused = None;
    for zone in &zones {
        let id = random_id()?;
        let msg = update(id, zone, name, value, op)?;
        let exchange = exchange((host, port), &key, msg, id);
        let rcode = tokio::time::timeout(TIMEOUT, exchange)
            .await
            .map_err(|_| format!("{server} did not answer within {} s", TIMEOUT.as_secs()))?
            .map_err(|e| format!("{server}: {e}"))?;
        match rcode {
            0 => return Ok(()),
            5 => refused = Some(zone),
            7 => {
                return Err(format!(
                    "{name} is a CNAME on {server}: the record belongs at the name it leads to"
                ));
            }
            NOTAUTH | 10 => {}
            r => {
                return Err(format!(
                    "{server} answered {} to the update of {zone}",
                    rcode_name(r)
                ));
            }
        }
    }
    Err(match refused {
        Some(zone) => format!(
            "{server} refuses the update of {zone}: check the key's secret, and that {} may change TXT records there",
            key.name
        ),
        None => format!(
            "{server} has no zone for {name} (looked for {}): give it in acme.dns_provider.zone",
            zones.join(", ")
        ),
    })
}

fn rcode_name(r: u8) -> String {
    let name = match r {
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP (it takes no updates)",
        6 => "YXDOMAIN",
        8 => "NXRRSET",
        _ => return format!("code {r}"),
    };
    name.to_owned()
}

fn random_id() -> Result<u16, String> {
    let mut id = [0; 2];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut id)
        .map_err(|_| "no randomness".to_owned())?;
    Ok(u16::from_be_bytes(id))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Sends `msg` signed; the code of an answer signed with the same key.
async fn exchange(server: (&str, u16), key: &Key, msg: Vec<u8>, id: u16) -> Result<u8, String> {
    let (signed, mac) = key.sign(msg, now())?;
    let len = u16::try_from(signed.len()).map_err(|_| "the update is too long")?;
    let io = |e: std::io::Error| e.to_string();
    let mut tcp = tokio::net::TcpStream::connect(server).await.map_err(io)?;
    let framed = [&len.to_be_bytes(), signed.as_slice()].concat();
    tcp.write_all(&framed).await.map_err(io)?;
    let n = usize::from(tcp.read_u16().await.map_err(io)?);
    let mut answer = vec![0; n];
    tcp.read_exact(&mut answer).await.map_err(io)?;
    key.check(&answer, id, &mac, now())
}

// ---- messages ----

fn put_name(out: &mut Vec<u8>, name: &str) -> Result<(), String> {
    let start = out.len();
    for label in name.split('.') {
        let len = u8::try_from(label.len())
            .ok()
            .filter(|l| (1..=63).contains(l));
        out.push(len.ok_or_else(|| format!("{name:?} is not a DNS name"))?);
        out.extend(label.bytes().map(|b| b.to_ascii_lowercase()));
    }
    out.push(0);
    if out.len() - start > 255 {
        return Err(format!("{name:?} is too long for a DNS name"));
    }
    Ok(())
}

fn put_u16s(out: &mut Vec<u8>, v: &[u16]) {
    out.extend(v.iter().flat_map(|v| v.to_be_bytes()));
}

/// An UPDATE that adds the TXT record, unless `name` is a CNAME, or takes
/// it away. Other values of the name stay.
fn update(id: u16, zone: &str, name: &str, value: &str, op: Op) -> Result<Vec<u8>, String> {
    let add = op == Op::Present;
    let mut m = Vec::with_capacity(512);
    put_u16s(
        &mut m,
        &[id, u16::from(UPDATE) << 11, 1, u16::from(add), 1, 0],
    );
    put_name(&mut m, zone)?;
    put_u16s(&mut m, &[SOA, IN]);
    if add {
        // "RRset does not exist": a server drops what is added beside a
        // CNAME without a word.
        put_name(&mut m, name)?;
        put_u16s(&mut m, &[CNAME, NONE, 0, 0, 0]);
    }
    put_name(&mut m, name)?;
    put_u16s(&mut m, &[TXT, if add { IN } else { NONE }]);
    m.extend(if add { TTL } else { 0 }.to_be_bytes());
    let len = u8::try_from(value.len()).map_err(|_| "the TXT value is too long")?;
    put_u16s(&mut m, &[u16::from(len) + 1]);
    m.push(len);
    m.extend(value.bytes());
    Ok(m)
}

/// Reads a message from the front; every read is checked.
struct Reader<'a> {
    msg: &'a [u8],
    at: usize,
}

const SHORT: &str = "its answer is cut short";

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.at.checked_add(n).ok_or(SHORT)?;
        let part = self.msg.get(self.at..end).ok_or(SHORT)?;
        self.at = end;
        Ok(part)
    }

    fn u16(&mut self) -> Result<u16, String> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    /// A name as it is signed: in full and in lower case.
    fn name(&mut self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        let mut at = self.at;
        let mut end = None;
        loop {
            let len = *self.msg.get(at).ok_or(SHORT)?;
            match len {
                0 => {
                    out.push(0);
                    self.at = end.unwrap_or(at + 1);
                    return Ok(out);
                }
                1..=63 => {
                    let label = self.msg.get(at..=at + usize::from(len)).ok_or(SHORT)?;
                    out.extend(label.iter().map(u8::to_ascii_lowercase));
                    at += label.len();
                }
                0xC0.. => {
                    let low = *self.msg.get(at + 1).ok_or(SHORT)?;
                    end.get_or_insert(at + 2);
                    let to = usize::from(u16::from_be_bytes([len & 0x3F, low]));
                    // Only backwards, so this ends.
                    if to >= at {
                        return Err("its answer has a name that goes in circles".into());
                    }
                    at = to;
                }
                _ => return Err("its answer has a name of an unknown kind".into()),
            }
            if out.len() > 255 {
                return Err("its answer has a name that is too long".into());
            }
        }
    }
}

/// The signature record of an answer.
struct Signature<'a> {
    /// Where the record starts.
    at: usize,
    name: Vec<u8>,
    algorithm: Vec<u8>,
    time: u64,
    fudge: u16,
    mac: &'a [u8],
    original_id: u16,
    error: u16,
    other: &'a [u8],
}

struct Answer<'a> {
    rcode: u8,
    signature: Option<Signature<'a>>,
}

fn read_answer(msg: &[u8], id: u16) -> Result<Answer<'_>, String> {
    let mut r = Reader { msg, at: 0 };
    let theirs = r.u16()?;
    let flags = r.u16()?;
    let opcode = (flags >> 11) as u8 & 0xF;
    if theirs != id || flags & 0x8000 == 0 || opcode != UPDATE {
        return Err("its answer is not about this update".into());
    }
    let [zones, a, b, additional] = [r.u16()?, r.u16()?, r.u16()?, r.u16()?].map(u32::from);
    for _ in 0..zones {
        r.name()?;
        r.take(4)?;
    }
    let records = a + b + additional;
    let mut signature = None;
    for i in 1..=records {
        let at = r.at;
        let name = r.name()?;
        let kind = r.u16()?;
        let class_and_ttl = r.take(6)?;
        let len = usize::from(r.u16()?);
        let data = r.at;
        r.take(len)?;
        if kind != TSIG {
            continue;
        }
        if i != records || additional == 0 {
            return Err("its answer has a signature in the wrong place".into());
        }
        // Signed as ANY and 0, whatever stands here.
        if class_and_ttl != [0, 255, 0, 0, 0, 0] {
            return Err("its answer has a broken signature record".into());
        }
        let end = r.at;
        r.at = data;
        let algorithm = r.name()?;
        let time = r.take(6)?.iter().fold(0, |t, b| t << 8 | u64::from(*b));
        let fudge = r.u16()?;
        let n = r.u16()?;
        let mac = r.take(n.into())?;
        let original_id = r.u16()?;
        let error = r.u16()?;
        let n = r.u16()?;
        let other = r.take(n.into())?;
        if r.at != end {
            return Err("its answer has a broken signature record".into());
        }
        signature = Some(Signature {
            at,
            name,
            algorithm,
            time,
            fudge,
            mac,
            original_id,
            error,
            other,
        });
    }
    Ok(Answer {
        rcode: (flags & 0xF) as u8,
        signature,
    })
}

// ---- keys ----

struct Key {
    name: String,
    /// The name and the algorithm as they are signed.
    name_wire: Vec<u8>,
    algorithm: Vec<u8>,
    key: hmac::Key,
}

impl Key {
    /// A key file as `tsig-keygen` writes it, or one line
    /// `[ALGORITHM:]NAME:SECRET` as `nsupdate -y` takes it. No part of the
    /// secret is in an error.
    fn parse(text: &str) -> Result<Self, String> {
        const FORM: &str = "the TSIG key file must hold one key as tsig-keygen writes it, or ALGORITHM:NAME:SECRET";
        let lines = text.lines().map(str::trim);
        let text = lines.filter(|l| !l.starts_with('#') && !l.starts_with("//"));
        let text = zeroize::Zeroizing::new(text.collect::<Vec<_>>().join("\n"));
        let mut parts = (None, None, None);
        if text.contains('{') {
            let gap = |c: char| c.is_whitespace() || "{};".contains(c);
            let mut words = text.split(gap).filter(|w| !w.is_empty());
            while let Some(word) = words.next() {
                let to = match word {
                    "key" => &mut parts.0,
                    "algorithm" => &mut parts.1,
                    "secret" => &mut parts.2,
                    _ => return Err(FORM.into()),
                };
                if to.is_some() {
                    return Err(FORM.into());
                }
                *to = words.next().map(|w| w.trim_matches('"'));
            }
        } else {
            let mut words = text.trim().rsplit(':');
            parts.2 = words.next();
            parts.0 = words.next();
            parts.1 = words.next().or(Some("hmac-sha256"));
            if words.next().is_some() {
                return Err(FORM.into());
            }
        }
        let (Some(name), Some(algorithm), Some(secret)) = parts else {
            return Err(FORM.into());
        };
        let name = super::lower(name).map_err(|_| "the TSIG key's name is not a DNS name")?;
        let algorithm = algorithm.trim_end_matches('.').to_ascii_lowercase();
        let kind = match algorithm.as_str() {
            "hmac-sha256" => hmac::HMAC_SHA256,
            "hmac-sha384" => hmac::HMAC_SHA384,
            "hmac-sha512" => hmac::HMAC_SHA512,
            _ => {
                return Err(
                    "the TSIG key's algorithm must be hmac-sha256, hmac-sha384 or hmac-sha512"
                        .into(),
                );
            }
        };
        let secret = base64::engine::general_purpose::STANDARD.decode(secret);
        let secret = zeroize::Zeroizing::new(secret.map_err(|_| "the TSIG secret is not base64")?);
        if secret.len() < 16 {
            return Err("the TSIG secret is shorter than 16 bytes".into());
        }
        let mut name_wire = Vec::new();
        put_name(&mut name_wire, &name)?;
        let mut wire = Vec::new();
        put_name(&mut wire, &algorithm)?;
        Ok(Self {
            name,
            name_wire,
            algorithm: wire,
            key: hmac::Key::new(kind, &secret),
        })
    }

    /// What is signed beside the message (RFC 8945, section 4.3.3).
    fn variables(&self, time: u64, fudge: u16, error: u16, other: &[u8]) -> Vec<u8> {
        let mut v = self.name_wire.clone();
        put_u16s(&mut v, &[ANY, 0, 0]);
        v.extend(&self.algorithm);
        v.extend(&time.to_be_bytes()[2..]);
        // `other` was read with a length of 16 bits, or is empty.
        let len = u16::try_from(other.len()).unwrap_or(u16::MAX);
        put_u16s(&mut v, &[fudge, error, len]);
        v.extend(other);
        v
    }

    /// `msg` with its signature record, and the signature.
    fn sign(&self, mut msg: Vec<u8>, time: u64) -> Result<(Vec<u8>, hmac::Tag), String> {
        let id = [msg[0], msg[1]];
        let mut signed = msg.clone();
        signed.extend(self.variables(time, FUDGE, 0, &[]));
        let mac = hmac::sign(&self.key, &signed);
        let len = |n: usize| u16::try_from(n).map_err(|_| "the update is too long".to_owned());
        msg.extend(&self.name_wire);
        put_u16s(&mut msg, &[TSIG, ANY, 0, 0]);
        let size = mac.as_ref().len();
        put_u16s(&mut msg, &[len(self.algorithm.len() + 16 + size)?]);
        msg.extend(&self.algorithm);
        msg.extend(&time.to_be_bytes()[2..]);
        put_u16s(&mut msg, &[FUDGE, len(size)?]);
        msg.extend(mac.as_ref());
        msg.extend(id);
        put_u16s(&mut msg, &[0, 0]);
        // One additional record: this one.
        msg[11] = 1;
        Ok((msg, mac))
    }

    /// The code of the answer to the message `id` signed with `request`.
    fn check(&self, msg: &[u8], id: u16, request: &hmac::Tag, now: u64) -> Result<u8, String> {
        let answer = read_answer(msg, id)?;
        let Some(s) = answer.signature else {
            // A refusal needs no proof: nothing was changed by it.
            return match answer.rcode {
                0 => Err("its answer is not signed, so it proves nothing".into()),
                r => Ok(r),
            };
        };
        if s.mac.is_empty() && s.error != 0 {
            return Err(match s.error {
                16 => format!("the secret of the key {} is another one there", self.name),
                17 => format!("it has no key {} with this algorithm", self.name),
                e => format!("it did not accept the signature (error {e})"),
            });
        }
        let request = request.as_ref();
        let mut signed = Vec::with_capacity(msg.len() + 256);
        put_u16s(&mut signed, &[request.len() as u16]);
        signed.extend(request);
        let start = signed.len();
        signed.extend(&msg[..s.at]);
        signed[start..start + 2].copy_from_slice(&s.original_id.to_be_bytes());
        let additional = u16::from_be_bytes([msg[10], msg[11]]) - 1;
        signed[start + 10..start + 12].copy_from_slice(&additional.to_be_bytes());
        signed.extend(self.variables(s.time, s.fudge, s.error, s.other));
        if s.name != self.name_wire
            || s.algorithm != self.algorithm
            || hmac::verify(&self.key, &signed, s.mac).is_err()
        {
            return Err("the signature of its answer is wrong".into());
        }
        if s.error == BADTIME || s.time.abs_diff(now) > FUDGE.into() {
            let there = match s.other {
                o if o.len() == 6 => o.iter().fold(0, |t, b| t << 8 | u64::from(*b)),
                _ => s.time,
            };
            return Err(format!(
                "its clock and this machine's are {} s apart",
                there.abs_diff(now)
            ));
        }
        match s.error {
            0 => Ok(answer.rcode),
            e => Err(format!("it did not accept the signature (error {e})")),
        }
    }
}

/// For the fuzz target: reads an answer nobody signed.
pub(super) fn fuzz(msg: &[u8]) {
    let id = msg.get(..2).map_or(0, |b| u16::from_be_bytes([b[0], b[1]]));
    let key = Key::parse("k:MDEyMzQ1Njc4OWFiY2RlZg==").expect("a key");
    let request = hmac::sign(&key.key, b"");
    assert_ne!(key.check(msg, id, &request, 0), Ok(0), "nobody signed it");
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LTEyMzQ=";

    fn hex(s: &str) -> Vec<u8> {
        let digits: Vec<u8> = s.chars().map(|c| c.to_digit(16).unwrap() as u8).collect();
        digits.chunks(2).map(|d| d[0] << 4 | d[1]).collect()
    }

    fn key() -> Key {
        Key::parse(&format!("hmac-sha256:acme-key:{SECRET}")).unwrap()
    }

    /// What BIND's `nsupdate` (9.10) sent for the same change.
    #[test]
    fn it_signs_as_nsupdate_does() {
        let theirs = hex(
            "ea6d28000001000100010001076578616d706c6503636f6d00000600010f5f61636d652d6368616c6c656e67650161c00c000500fe000000000000c01d001000010000003c00080776616c75652d310861636d652d6b65790000fa00ff00000000003d0b686d61632d7368613235360000006b2cced1012c00205b25bf40c4d9d47dba728d115abe8d3ddcd95826ec8dafd57c75bcc9b45ec59aea6d00000000",
        );
        let record = theirs
            .windows(9)
            .position(|w| w == b"\x08acme-key")
            .unwrap();
        let mut plain = theirs[..record].to_vec();
        plain[11] = 0;
        let (ours, _) = key().sign(plain, 0x6b2c_ced1).unwrap();
        assert_eq!(ours, theirs);
        // The same change, but for its names, which it shortens.
        let mine = update(
            0xea6d,
            "example.com",
            "_acme-challenge.a.example.com",
            "value-1",
            Op::Present,
        )
        .unwrap();
        assert_eq!(mine[..12], [&theirs[..11], &[0]].concat());
        assert!(mine.ends_with(b"\0\x10\0\x01\0\0\0\x3c\0\x08\x07value-1"));
    }

    /// An answer as a server signs it.
    fn answer(key: &Key, id: u16, request: &hmac::Tag, rcode: u8, time: u64) -> Vec<u8> {
        let mut m = Vec::new();
        put_u16s(&mut m, &[id, 0xA800 | u16::from(rcode), 1, 0, 0, 0]);
        put_name(&mut m, "example.com").unwrap();
        put_u16s(&mut m, &[SOA, IN]);
        let mut signed = Vec::new();
        put_u16s(&mut signed, &[32]);
        signed.extend(request.as_ref());
        signed.extend(&m);
        signed.extend(key.variables(time, FUDGE, 0, &[]));
        let mac = hmac::sign(&key.key, &signed);
        let (mut out, own) = key.sign(m, time).unwrap();
        let at = out.len() - 6 - own.as_ref().len();
        out[at..at + 32].copy_from_slice(mac.as_ref());
        out
    }

    #[test]
    fn only_a_signed_answer_to_this_update_counts() {
        let key = key();
        let (_, request) = key.sign(vec![0; 12], 1_000).unwrap();
        let good = answer(&key, 7, &request, 0, 1_000);
        assert_eq!(key.check(&good, 7, &request, 1_100), Ok(0));
        let refusal = answer(&key, 7, &request, 5, 1_000);
        assert_eq!(key.check(&refusal, 7, &request, 1_000), Ok(5));

        let why = |msg: &[u8], id, request: &hmac::Tag, now| {
            key.check(msg, id, request, now).expect_err("not taken")
        };
        assert!(why(&good, 8, &request, 1_000).contains("not about this"));
        assert!(why(&good, 7, &request, 1_301).contains("clock"));
        // Made for another request, or changed on the way.
        let (_, other) = key.sign(vec![1; 12], 1_000).unwrap();
        assert!(why(&good, 7, &other, 1_000).contains("wrong"));
        for at in 2..good.len() {
            let mut bad = good.clone();
            bad[at] ^= 1;
            assert_ne!(key.check(&bad, 7, &request, 1_000), Ok(0), "byte {at}");
            assert!(key.check(&good[..at], 7, &request, 1_000).is_err());
        }
        // Without a signature a refusal is one, and a yes is none.
        let mut bare = good[..12 + 13 + 4].to_vec();
        bare[11] = 0;
        assert!(why(&bare, 7, &request, 1_000).contains("not signed"));
        bare[3] |= NOTAUTH;
        assert_eq!(key.check(&bare, 7, &request, 1_000), Ok(NOTAUTH));
        // A server that does not know the key says so without one.
        let mut unknown = bare;
        unknown[11] = 1;
        unknown.extend(&key.name_wire);
        put_u16s(&mut unknown, &[TSIG, ANY, 0, 0, 13 + 16]);
        unknown.extend(&key.algorithm);
        put_u16s(&mut unknown, &[0, 0, 0, FUDGE, 0, 7, 17, 0]);
        assert!(why(&unknown, 7, &request, 1_000).contains("no key acme-key"));
    }

    #[test]
    fn names_in_answers_end() {
        let name = |msg: &[u8], at| Reader { msg, at }.name();
        assert_eq!(name(b"\x03CoM\0\x01a\xC0\0", 5).unwrap(), b"\x01a\x03com\0");
        for bad in [
            &b"\xC0\0"[..],
            b"\x01a\xC0\0",
            b"\x05ab",
            b"\x80",
            b"",
            b"\xC0",
        ] {
            assert!(name(bad, 0).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn key_files_are_read_as_the_tools_write_them() {
        let bind = format!(
            "# made by tsig-keygen\nkey \"acme-key\" {{\n\talgorithm hmac-sha512;\n\tsecret \"{SECRET}\";\n}};\n"
        );
        let k = Key::parse(&bind).unwrap();
        assert_eq!(k.name, "acme-key");
        assert_eq!(k.algorithm, b"\x0bhmac-sha512\0");
        let k = Key::parse(&format!("Acme.Example.:{SECRET}\n")).unwrap();
        assert_eq!(k.name_wire, b"\x04acme\x07example\0");
        assert_eq!(k.algorithm, b"\x0bhmac-sha256\0");
        for (bad, why) in [
            (String::new(), "must hold"),
            (SECRET.to_owned(), "must hold"),
            (format!("a:b:c:{SECRET}"), "must hold"),
            (format!("{bind}{bind}"), "must hold"),
            (bind.replace("secret", "sekret"), "must hold"),
            (format!("hmac-md5:k:{SECRET}"), "algorithm"),
            (format!("hmac-sha1:k:{SECRET}"), "algorithm"),
            (format!("a b:{SECRET}"), "name"),
            ("k:%%%%".into(), "base64"),
            ("k:c2hvcnQ=".into(), "shorter"),
        ] {
            let e = Key::parse(&bad).err().unwrap_or_default();
            assert!(e.contains(why), "{bad}: {e}");
            assert!(!e.contains(SECRET), "{e}");
        }
    }

    /// Against a real name server with the zones example.com and
    /// sub.example.com open to `acme-key` and closed.org not.
    #[tokio::test]
    #[ignore = "run by scripts/rfc2136-e2e.sh"]
    async fn a_real_name_server_takes_the_updates() {
        let (Ok(server), Ok(udp), Ok(keys)) = (
            std::env::var("RFC2136_SERVER"),
            std::env::var("RFC2136_UDP"),
            std::env::var("RFC2136_KEYS"),
        ) else {
            panic!("give the server and its keys");
        };
        let p = |key: &str, zone: Option<&str>| DnsProvider {
            provider: ployrix_gateway_config::DnsProviderKind::Rfc2136,
            api_token_file: std::path::Path::new(&keys).join(key),
            zone_id: None,
            zone: zone.map(str::to_owned),
            server: Some(server.clone()),
            api_url: None,
            propagation_seconds: 0,
            propagation_check: None,
        };
        let there = |name: &str| {
            let (host, port) = udp.split_once(':').expect("an address");
            let out = std::process::Command::new("dig")
                .args(["+short", "+norecurse", "TXT", name, "-p", port])
                .arg(format!("@{host}"))
                .output()
                .expect("dig");
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            let mut v: Vec<_> = text.lines().map(str::to_owned).collect();
            v.sort();
            v
        };
        let own = p("key", None);
        for name in [
            "_acme-challenge.a.example.com",
            "_acme-challenge.b.sub.example.com",
        ] {
            let run = async |v: &str, op| run(&own, name, v, op).await.expect(name);
            run("one", Op::Present).await;
            run("two", Op::Present).await;
            run("two", Op::Present).await;
            assert_eq!(there(name), ["\"one\"", "\"two\""], "{name}");
            run("one", Op::Cleanup).await;
            run("one", Op::Cleanup).await;
            assert_eq!(there(name), ["\"two\""], "{name}");
            run("two", Op::Cleanup).await;
            assert!(there(name).is_empty(), "{name}");
        }
        for (what, key, zone, name) in [
            (
                "a zone it may not change",
                "key",
                None,
                "_acme-challenge.closed.org",
            ),
            (
                "a zone that is not there",
                "key",
                None,
                "_acme-challenge.missing.net",
            ),
            ("a CNAME", "key", None, "_acme-challenge.alias.example.com"),
            (
                "another secret",
                "wrong",
                Some("example.com"),
                "_acme-challenge.a.example.com",
            ),
            (
                "another key",
                "unknown",
                Some("example.com"),
                "_acme-challenge.a.example.com",
            ),
        ] {
            let e = run(&p(key, zone), name, "v", Op::Present).await;
            println!("{what}: {}", e.expect_err(what));
            assert!(there(name).iter().all(|v| v != "\"v\""), "{what}");
        }
    }
}
