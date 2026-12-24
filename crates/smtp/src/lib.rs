//! Minimal SMTP client for email notifications (RFC 5321): implicit TLS or
//! STARTTLS with certificate verification against the Mozilla roots, AUTH
//! PLAIN or LOGIN, one plain-text UTF-8 message. Blocking; called from a
//! blocking task. Errors never contain the password.

use std::{
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
    sync::Arc,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned, pki_types::ServerName};

const TIMEOUT: Duration = Duration::from_secs(15);
/// Longest one message may take, however the server drips its answers.
const SESSION: Duration = Duration::from_secs(60);
const MAX_REPLY: usize = 64 * 1024;

/// How the connection is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    /// TLS from the first byte (usually port 465).
    Tls,
    /// Plain connection upgraded with STARTTLS before anything is sent (port 587).
    StartTls,
    /// No encryption: only allowed to a loopback relay.
    None,
}

impl Security {
    pub fn parse(s: &str) -> Option<Security> {
        match s {
            "tls" => Some(Security::Tls),
            "starttls" => Some(Security::StartTls),
            "none" => Some(Security::None),
            _ => None,
        }
    }
}

pub struct Server<'a> {
    pub host: &'a str,
    pub port: u16,
    pub security: Security,
    pub username: Option<&'a str>,
    pub password: Option<&'a str>,
}

impl std::fmt::Debug for Server<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("security", &self.security)
            .field("username", &self.username)
            .field("password", &self.password.map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Debug)]
pub struct Mail<'a> {
    pub from: &'a str,
    pub to: &'a [String],
    pub subject: &'a str,
    pub body: &'a str,
}

/// A plausible mailbox (`local@domain`) without characters that could
/// change the SMTP dialogue or the headers.
pub fn valid_address(a: &str) -> bool {
    let ok_chars = a.len() <= 254
        && a.bytes().all(|b| {
            b.is_ascii_graphic()
                && !matches!(b, b'<' | b'>' | b',' | b';' | b'"' | b'(' | b')' | b'\\')
        });
    match a.rsplit_once('@') {
        Some((local, domain)) => {
            ok_chars
                && !local.is_empty()
                && local.len() <= 64
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && domain
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        }
        None => false,
    }
}

/// A socket nothing is waited for after a certain time.
struct Timed {
    stream: TcpStream,
    until: Instant,
}

impl Timed {
    /// How long the next call may wait.
    fn left(&self) -> std::io::Result<Option<Duration>> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        Ok(Some(left.min(TIMEOUT)))
    }
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.stream.set_read_timeout(self.left()?)?;
        self.stream.read(buf)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream.set_write_timeout(self.left()?)?;
        self.stream.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

enum Conn {
    Plain(Timed),
    Tls(Box<StreamOwned<ClientConnection, Timed>>),
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Conn::Plain(s) => s.read(buf),
            Conn::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Conn::Plain(s) => s.write(buf),
            Conn::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Conn::Plain(s) => s.flush(),
            Conn::Tls(s) => s.flush(),
        }
    }
}

struct Session {
    conn: Conn,
    /// Bytes read past the last reply (none are expected).
    buf: Vec<u8>,
}

fn io(what: &str) -> impl Fn(std::io::Error) -> String + '_ {
    move |e| format!("{what}: {}", e.kind())
}

impl Session {
    /// One reply (possibly multi-line): (code, text lines).
    fn reply(&mut self) -> Result<(u16, Vec<String>), String> {
        let mut lines = Vec::new();
        let mut size = 0;
        loop {
            let line = self.line()?;
            size += line.len();
            if size > MAX_REPLY {
                return Err("the server's reply is too long".into());
            }
            let code = line
                .get(..3)
                .and_then(|c| c.parse::<u16>().ok())
                .ok_or_else(|| {
                    format!(
                        "unexpected reply from the server: {}",
                        line.chars().take(80).collect::<String>()
                    )
                })?;
            let more = line.as_bytes().get(3) == Some(&b'-');
            lines.push(line.get(4..).unwrap_or("").to_owned());
            if !more {
                return Ok((code, lines));
            }
        }
    }

    fn line(&mut self) -> Result<String, String> {
        loop {
            if let Some(i) = self.buf.windows(2).position(|w| w == b"\r\n") {
                let line: Vec<u8> = self.buf.drain(..i + 2).take(i).collect();
                return Ok(String::from_utf8_lossy(&line).into_owned());
            }
            if self.buf.len() > MAX_REPLY {
                return Err("the server's reply is too long".into());
            }
            let mut chunk = [0u8; 4096];
            let n = self
                .conn
                .read(&mut chunk)
                .map_err(io("reading from the server"))?;
            if n == 0 {
                return Err("the server closed the connection".into());
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    fn send(&mut self, line: &str) -> Result<(), String> {
        self.conn
            .write_all(format!("{line}\r\n").as_bytes())
            .and_then(|()| self.conn.flush())
            .map_err(io("writing to the server"))
    }

    /// Sends `line` and expects a reply with code `want`. `shown` replaces
    /// the command in errors (for AUTH lines).
    fn command(&mut self, line: &str, want: u16, shown: &str) -> Result<Vec<String>, String> {
        self.send(line)?;
        self.expect(want, shown)
    }

    fn expect(&mut self, want: u16, after: &str) -> Result<Vec<String>, String> {
        let (code, text) = self.reply()?;
        if code == want {
            Ok(text)
        } else {
            Err(format!(
                "{after}: the server answered {code} {}",
                text.join(" ").chars().take(200).collect::<String>()
            ))
        }
    }
}

fn tls(stream: Timed, host: &str, roots: Arc<RootCertStore>) -> Result<Conn, String> {
    #[allow(deprecated)] // ring has no post-quantum groups; enough for SMTP
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name =
        ServerName::try_from(host.to_owned()).map_err(|_| "invalid server name".to_owned())?;
    let conn = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let mut s = StreamOwned::new(conn, stream);
    // Handshake now, so certificate problems are reported as such.
    while s.conn.is_handshaking() {
        s.conn
            .complete_io(&mut s.sock)
            .map_err(|e| format!("TLS with {host} failed: {e}"))?;
    }
    Ok(Conn::Tls(Box::new(s)))
}

/// The Mozilla root certificates (same set as the HTTPS notifications).
pub fn default_roots() -> Arc<RootCertStore> {
    Arc::new(RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    })
}

fn loopback(host: &str) -> bool {
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|i| i.is_loopback())
}

fn encode_header(text: &str) -> String {
    if text.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        text.to_owned()
    } else {
        format!("=?utf-8?B?{}?=", B64.encode(text))
    }
}

/// The message: headers, then the body base64-encoded (works with every
/// server, also without 8BITMIME).
pub fn message(mail: &Mail<'_>, date: &str, id: &str) -> String {
    let body = B64.encode(mail.body.replace("\r\n", "\n").replace('\n', "\r\n"));
    let mut wrapped = String::new();
    for chunk in body.as_bytes().chunks(76) {
        wrapped.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        wrapped.push_str("\r\n");
    }
    format!(
        "From: Ployrix <{from}>\r\nTo: {to}\r\nSubject: {subject}\r\nDate: {date}\r\nMessage-ID: <{id}>\r\n\
         MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\
         Auto-Submitted: auto-generated\r\n\r\n{wrapped}",
        from = mail.from,
        to = mail.to.join(", "),
        subject = encode_header(mail.subject),
    )
}

/// Sends one message using `message_id_domain` in the generated `Message-ID`.
/// `roots` verifies the server certificate.
pub fn send_from_domain(
    server: &Server<'_>,
    mail: &Mail<'_>,
    roots: Arc<RootCertStore>,
    message_id_domain: &str,
) -> Result<(), String> {
    if server.security == Security::None && !loopback(server.host) {
        return Err("an unencrypted connection is only allowed to a relay on this machine".into());
    }
    if !valid_address(mail.from) || mail.to.is_empty() || !mail.to.iter().all(|a| valid_address(a))
    {
        return Err("invalid sender or recipient address".into());
    }
    let addrs: Vec<_> = (server.host, server.port)
        .to_socket_addrs()
        .map_err(|_| format!("host {} not found", server.host))?
        .collect();
    // Every address in turn (`localhost` is often ::1 first, the relay on 127.0.0.1).
    let mut last = format!("host {} not found", server.host);
    let mut stream = None;
    let until = Instant::now() + SESSION;
    for addr in &addrs {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(addr, left.min(TIMEOUT)) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last = io("connecting to the mail server")(e),
        }
    }
    let stream = stream.ok_or(last)?;
    let stream = Timed { stream, until };
    let conn = match server.security {
        Security::Tls => tls(stream, server.host, roots.clone())?,
        _ => Conn::Plain(stream),
    };
    let mut s = Session {
        conn,
        buf: Vec::new(),
    };
    s.expect(220, "greeting")?;
    let mut caps = s.command("EHLO ployrix", 250, "EHLO")?;
    if server.security == Security::StartTls {
        if !caps.iter().any(|c| c.eq_ignore_ascii_case("STARTTLS")) {
            return Err("the server does not offer STARTTLS; choose TLS or another port".into());
        }
        s.command("STARTTLS", 220, "STARTTLS")?;
        if !s.buf.is_empty() {
            return Err("the server sent data before the TLS handshake".into());
        }
        let Conn::Plain(stream) = s.conn else {
            return Err("internal: STARTTLS on an encrypted connection".into());
        };
        s.conn = tls(stream, server.host, roots)?;
        caps = s.command("EHLO ployrix", 250, "EHLO after STARTTLS")?;
    }
    if let (Some(user), Some(pass)) = (server.username, server.password) {
        let auth = caps
            .iter()
            .find_map(|c| {
                c.to_ascii_uppercase()
                    .strip_prefix("AUTH")
                    .map(str::to_owned)
            })
            .unwrap_or_default();
        if auth.split_whitespace().any(|m| m == "PLAIN") {
            let token = B64.encode(format!("\0{user}\0{pass}"));
            s.command(&format!("AUTH PLAIN {token}"), 235, "AUTH PLAIN")?;
        } else if auth.split_whitespace().any(|m| m == "LOGIN") {
            s.command("AUTH LOGIN", 334, "AUTH LOGIN")?;
            s.command(&B64.encode(user), 334, "AUTH LOGIN user name")?;
            s.command(&B64.encode(pass), 235, "AUTH LOGIN password")?;
        } else {
            return Err("the server offers no supported login method (PLAIN or LOGIN)".into());
        }
    }
    s.command(&format!("MAIL FROM:<{}>", mail.from), 250, "MAIL FROM")?;
    for to in mail.to {
        s.command(&format!("RCPT TO:<{to}>"), 250, &format!("recipient {to}"))?;
    }
    s.command("DATA", 354, "DATA")?;
    // RFC 7231's date is a valid RFC 5322 date (zone "GMT").
    let date = httpdate::fmt_http_date(std::time::SystemTime::now());
    let text = message(
        mail,
        &date,
        &format!(
            "{}@{message_id_domain}",
            ployrix_security::random_token().map_err(|e| e.to_string())?
        ),
    );
    // Dot-stuffing: a line starting with '.' gets another one.
    let mut data = String::with_capacity(text.len() + 8);
    for line in text.split_inclusive("\r\n") {
        if line.starts_with('.') {
            data.push('.');
        }
        data.push_str(line);
    }
    data.push_str(".\r\n");
    s.conn
        .write_all(data.as_bytes())
        .and_then(|()| s.conn.flush())
        .map_err(io("sending the message"))?;
    s.expect(250, "message")?;
    let _ = s.send("QUIT");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        for ok in ["ops@example.com", "a.b+tag@mail.example.co.uk"] {
            assert!(valid_address(ok), "{ok}");
        }
        for bad in [
            "",
            "ops",
            "@example.com",
            "ops@",
            "ops@example",
            "a b@x.io",
            "a@x.io\r\nRCPT TO:<b@y.io>",
            "<a@x.io>",
            "a@-x.io.",
        ] {
            assert!(!valid_address(bad), "{bad:?}");
        }
    }

    #[test]
    fn message_is_encoded() {
        let to = vec!["a@x.io".to_owned(), "b@x.io".to_owned()];
        let m = message(
            &Mail {
                from: "ployrix@x.io",
                to: &to,
                subject: "Dağıtım başarısız: web",
                body: "line 1\n.line 2\n",
            },
            "Sat, 28 Nov 2026 10:00:00 +0000",
            "id@ployrix",
        );
        assert!(m.contains("To: a@x.io, b@x.io\r\n"));
        assert!(m.contains("Subject: =?utf-8?B?"));
        assert!(m.contains("Content-Transfer-Encoding: base64\r\n"));
        assert!(m.contains("Auto-Submitted: auto-generated\r\n\r\n"));
        let body: String = m.split("\r\n\r\n").nth(1).unwrap().split("\r\n").collect();
        assert_eq!(B64.decode(body).unwrap(), b"line 1\r\n.line 2\r\n");
        assert!(m.lines().all(|l| l.len() <= 998));
    }

    #[test]
    fn plain_connections_only_to_loopback() {
        let to = vec!["a@x.io".to_owned()];
        let mail = Mail {
            from: "p@x.io",
            to: &to,
            subject: "s",
            body: "b",
        };
        let server = |host| Server {
            host,
            port: 25,
            security: Security::None,
            username: None,
            password: None,
        };
        let e = send_from_domain(
            &server("smtp.example.com"),
            &mail,
            default_roots(),
            "ployrix",
        )
        .unwrap_err();
        assert!(e.contains("only allowed"), "{e}");
    }

    /// A server on this machine that answers with `write`.
    fn with_server(
        write: impl FnOnce(TcpStream) + Send + 'static,
    ) -> (Result<(), String>, Duration) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || write(l.accept().unwrap().0));
        let to = vec!["a@x.io".to_owned()];
        let mail = Mail {
            from: "p@x.io",
            to: &to,
            subject: "s",
            body: "b",
        };
        let server = Server {
            host: "127.0.0.1",
            port,
            security: Security::None,
            username: None,
            password: None,
        };
        let at = Instant::now();
        let r = send_from_domain(&server, &mail, default_roots(), "ployrix");
        (r, at.elapsed())
    }

    #[test]
    fn an_endless_reply_ends() {
        let line = format!("220-{}\r\n", "x".repeat(1_000));
        let (r, _) = with_server(move |mut s| while s.write_all(line.as_bytes()).is_ok() {});
        assert_eq!(r, Err("the server's reply is too long".into()));
    }

    #[test]
    fn nothing_is_waited_for_after_its_time() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let mut peer = l.accept().unwrap().0;
        let drip = std::thread::spawn(move || {
            while peer.write_all(b"2").is_ok() {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let until = Instant::now() + Duration::from_millis(300);
        let mut s = Session {
            conn: Conn::Plain(Timed { stream, until }),
            buf: Vec::new(),
        };
        let e = s.expect(220, "greeting").unwrap_err();
        assert!(e.contains("timed out") || e.contains("would block"), "{e}");
        assert!(until.elapsed() < Duration::from_secs(5));
        drop(s);
        drip.join().unwrap();
    }
}
