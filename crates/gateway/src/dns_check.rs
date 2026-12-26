//! DNS-01 propagation check (feature `dns-check`): before the CA is asked to
//! validate, each `_acme-challenge` TXT record is looked up on the
//! authoritative nameservers of its zone until all of them serve it. Before
//! that, where the record goes when its name is a CNAME.
//!
//! DNS messages are built and parsed by `hickory-proto`; this module only
//! sends them (UDP, then TCP when an answer is truncated) with a time limit
//! on every query.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use ployrix_gateway_config::{MAX_CHECK_SERVERS, PropagationCheck};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// The longest wait for one answer.
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
/// Between two rounds of lookups.
const ROUND_PAUSE: Duration = Duration::from_secs(2);
/// CNAMEs followed from a challenge name.
const MAX_CNAMES: usize = 8;
/// Largest UDP answer read (an EDNS-sized buffer).
const UDP_BUFFER: usize = 4096;

/// Waits until every `(fqdn, value)` TXT record is served by all
/// authoritative nameservers of its zone, at most `limit`. The error names
/// the first record not seen and why.
pub async fn wait_visible(
    records: &[(String, String)],
    check: &PropagationCheck,
    limit: Duration,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + limit;
    let resolvers = if check.resolvers.is_empty() {
        system_resolvers()
    } else {
        check.resolvers.clone()
    };
    let mut pending: Vec<&(String, String)> = records.iter().collect();
    let mut last = String::new();
    loop {
        let mut still = Vec::new();
        for r in pending {
            // No lookup outlives the limit, however many servers it asks.
            let looked =
                tokio::time::timeout_at(deadline, served_everywhere(&r.0, &r.1, check, &resolvers))
                    .await
                    .unwrap_or_else(|_| Err("the lookups did not finish in time".into()));
            match looked {
                Ok(()) => {}
                Err(why) => {
                    last = format!("{}: {why}", r.0);
                    still.push(r);
                }
            }
        }
        if still.is_empty() {
            return Ok(());
        }
        pending = still;
        if tokio::time::Instant::now() + ROUND_PAUSE >= deadline {
            return Err(format!(
                "the DNS-01 record was not visible on the authoritative nameservers within {} s ({last})",
                limit.as_secs()
            ));
        }
        tokio::time::sleep(ROUND_PAUSE).await;
    }
}

/// The longest that finding out where a record goes may take.
const FOLLOW_LIMIT: Duration = Duration::from_secs(10);

/// Why it is not known where a record goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoPlace {
    /// Nobody could be asked.
    Unknown(String),
    /// A CNAME leads to where it must not go.
    Taken(String),
}

/// Where the TXT record of `fqdn` belongs when a CNAME leads elsewhere: a
/// name cannot have both. `None`: at `fqdn` itself.
///
/// The answer of a wildcard (`*.example.com CNAME …`) is none: a record of
/// its own at `fqdn` comes before it.
///
/// Whoever has the CNAME chooses the name, and the gateway may write in
/// zones of others too. A new record there takes the name out of a wildcard
/// (RFC 4592): `app.example.com` would be gone while it is there. So only
/// names made for this are written to, `_acme-challenge.…`, and those where
/// nothing else is; and of the first none that is below a name which only a
/// wildcard serves.
pub async fn record_name(
    fqdn: &str,
    check: Option<&PropagationCheck>,
) -> Result<Option<String>, NoPlace> {
    let resolvers = match check {
        Some(c) if !c.resolvers.is_empty() => c.resolvers.clone(),
        _ => system_resolvers(),
    };
    let mut name =
        Name::from_ascii(fqdn).map_err(|e| NoPlace::Unknown(format!("not a DNS name: {e}")))?;
    name.set_fqdn(true);
    let end = match tokio::time::timeout(FOLLOW_LIMIT, end_of_cnames(&name, &resolvers)).await {
        Ok(end) => end.map_err(NoPlace::Unknown)?,
        Err(_) => {
            let why = format!("no answer within {} s", FOLLOW_LIMIT.as_secs());
            return Err(NoPlace::Unknown(why));
        }
    };
    let Some(end) = end else { return Ok(None) };
    let to = end.to_ascii();
    let made_for_it =
        (end.iter().next()).is_some_and(|l| l.eq_ignore_ascii_case(b"_acme-challenge"));
    let look = async {
        if !made_for_it {
            let there = records(&end, &resolvers).await?;
            let why = (there.first()).map(|(kind, _)| format!("{to} has {kind} records already"));
            return Ok::<_, String>(why);
        }
        let of = end.base_name();
        let only = only_a_wildcard_serves(&of, &resolvers).await?;
        Ok(only.then(|| {
            format!(
                "{} is served by a wildcard, which a record below it would take it out of (or the resolver answers for names that are not there)",
                of.to_ascii()
            )
        }))
    };
    let why = match tokio::time::timeout(FOLLOW_LIMIT, look).await {
        Ok(Ok(None)) => None,
        Ok(Ok(Some(why))) => Some(why),
        Ok(Err(e)) => Some(format!(
            "whether {to} is in use could not be looked up: {e}"
        )),
        Err(_) => Some(format!(
            "whether {to} is in use could not be looked up in time"
        )),
    };
    if let Some(why) = why {
        return Err(NoPlace::Taken(format!(
            "the CNAME of {fqdn} leads to {to}, and no record is written there: {why}. \
             Let it lead to a name that nothing else uses, in a zone without a wildcard"
        )));
    }
    tracing::info!(name = %fqdn, %to, "the DNS-01 record goes to where a CNAME leads");
    Ok(Some(to))
}

/// What is at `name`, its own records or a wildcard's (of the kinds that
/// matter to visitors and mail); values of earlier validations are none.
async fn records(
    name: &Name,
    resolvers: &[SocketAddr],
) -> Result<Vec<(RecordType, RData)>, String> {
    let ask = async |kind: RecordType| {
        let answer = ask_any(resolvers, name, kind).await?;
        let code = answer.metadata.response_code;
        if code != ResponseCode::NoError && code != ResponseCode::NXDomain {
            return Err(format!("the resolver answered {code}"));
        }
        let old = |r: &RData| match r {
            RData::TXT(t) => {
                let value = t.txt_data.concat();
                let base64 = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
                value.len() == 43 && value.iter().all(base64)
            }
            _ => false,
        };
        let there = answer
            .answers
            .into_iter()
            .map(|r| r.data)
            .filter(|r| !old(r));
        Ok::<_, String>(there.map(|r| (kind, r)).collect::<Vec<_>>())
    };
    let (a, aaaa, mx, txt) = tokio::try_join!(
        ask(RecordType::A),
        ask(RecordType::AAAA),
        ask(RecordType::MX),
        ask(RecordType::TXT)
    )?;
    Ok([a, aaaa, mx, txt].concat())
}

/// Whether what `name` answers is a wildcard's of a name above it. Then so
/// does any name below `name`, and any beside it; one that is there itself,
/// with records or with names below it, ends the wildcard there.
///
/// Where names below `name` and beside it answer, there are two wildcards or
/// one, and only a `name` without records is sure to be there itself: what
/// they answer tells nothing, as one wildcard may give each question another
/// address.
async fn only_a_wildcard_serves(name: &Name, resolvers: &[SocketAddr]) -> Result<bool, String> {
    if records(&unused(name)?, resolvers).await?.is_empty() {
        return Ok(false);
    }
    let beside = unused(&name.base_name())?;
    let (own, beside) = tokio::try_join!(records(name, resolvers), records(&beside, resolvers))?;
    Ok(!own.is_empty() && !beside.is_empty())
}

/// A name right below `name` that nobody has.
fn unused(name: &Name) -> Result<Name, String> {
    let id = Message::query().metadata.id;
    Name::from_ascii(format!("_ployrix-{id:04x}"))
        .and_then(|n| n.append_domain(name))
        .map_err(|e| e.to_string())
}

async fn end_of_cnames(name: &Name, resolvers: &[SocketAddr]) -> Result<Option<Name>, String> {
    let ask = |name: Name| async move {
        let answer = ask_any(resolvers, &name, RecordType::CNAME).await?;
        Ok::<_, String>(cname_of(&answer, &name))
    };
    let Some(first) = ask(name.clone()).await? else {
        return Ok(None);
    };
    if ask(unused(&name.base_name())?).await?.as_ref() == Some(&first) {
        return Ok(None);
    }
    let mut end = first;
    for _ in 0..MAX_CNAMES {
        match ask(end.clone()).await? {
            Some(next) => end = next,
            None => return Ok(Some(end)),
        }
    }
    Err(format!("more than {MAX_CNAMES} CNAMEs"))
}

/// Whether every nameserver of `fqdn`'s zone serves `value` (following
/// CNAMEs to the name that holds the record).
async fn served_everywhere(
    fqdn: &str,
    value: &str,
    check: &PropagationCheck,
    resolvers: &[SocketAddr],
) -> Result<(), String> {
    let mut name = Name::from_ascii(fqdn).map_err(|e| format!("not a DNS name: {e}"))?;
    name.set_fqdn(true);
    for _ in 0..=MAX_CNAMES {
        // One entry per nameserver: its addresses, any of which may answer.
        let servers: Vec<Vec<SocketAddr>> = if check.nameservers.is_empty() {
            zone_nameservers(&name, resolvers, check.nameserver_port).await?
        } else {
            check.nameservers.iter().map(|a| vec![*a]).collect()
        };
        let mut next = None;
        for addrs in &servers {
            let (ns, answer) = ask_first(addrs, &name).await?;
            if answer.metadata.response_code != ResponseCode::NoError
                && answer.metadata.response_code != ResponseCode::NXDomain
            {
                return Err(format!("{ns} answered {}", answer.metadata.response_code));
            }
            if has_txt(&answer, &name, value) {
                continue;
            }
            match cname_of(&answer, &name) {
                Some(target) => next = Some(target),
                None => return Err(format!("not yet served by {ns}")),
            }
        }
        match next {
            // All of them served it.
            None => return Ok(()),
            Some(target) => name = target,
        }
    }
    Err(format!("more than {MAX_CNAMES} CNAMEs"))
}

/// The TXT answer of the first of a nameserver's addresses that answers
/// (an address family this host cannot reach is passed over).
async fn ask_first(addrs: &[SocketAddr], name: &Name) -> Result<(SocketAddr, Message), String> {
    let mut last = String::from("no address");
    for a in addrs {
        match ask(*a, name, RecordType::TXT, false).await {
            Ok(m) => return Ok((*a, m)),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn has_txt(m: &Message, name: &Name, value: &str) -> bool {
    m.answers.iter().any(|r| {
        r.name == *name
            && matches!(&r.data, RData::TXT(t)
                if t.txt_data.concat() == value.as_bytes())
    })
}

fn cname_of(m: &Message, name: &Name) -> Option<Name> {
    m.answers.iter().find_map(|r| match &r.data {
        RData::CNAME(c) if r.name == *name => Some(c.0.clone()),
        _ => None,
    })
}

/// The addresses of the nameservers of the zone holding `name`: the
/// closest enclosing name with NS records, asked of `resolvers`.
async fn zone_nameservers(
    name: &Name,
    resolvers: &[SocketAddr],
    port: u16,
) -> Result<Vec<Vec<SocketAddr>>, String> {
    if resolvers.is_empty() {
        return Err("no resolver to find the zone's nameservers (/etc/resolv.conf has none; set propagation_check.resolvers)".into());
    }
    let mut zone = name.clone();
    loop {
        let answer = ask_any(resolvers, &zone, RecordType::NS).await?;
        let hosts: Vec<Name> = answer
            .answers
            .iter()
            .filter_map(|r| match &r.data {
                RData::NS(ns) if r.name == zone => Some(ns.0.clone()),
                _ => None,
            })
            .take(MAX_CHECK_SERVERS)
            .collect();
        if !hosts.is_empty() {
            let mut out = Vec::new();
            for host in &hosts {
                // At most one address of each family per nameserver.
                let ips = addresses(&answer, host, resolvers).await?;
                let v4 = ips.iter().find(|ip| ip.is_ipv4());
                let v6 = ips.iter().find(|ip| ip.is_ipv6());
                let addrs: Vec<SocketAddr> = v4
                    .into_iter()
                    .chain(v6)
                    .map(|ip| SocketAddr::new(*ip, port))
                    .collect();
                if !addrs.is_empty() {
                    out.push(addrs);
                }
            }
            if out.is_empty() {
                return Err(format!("the nameservers of {zone} have no addresses"));
            }
            return Ok(out);
        }
        if zone.is_root() {
            return Err(format!("no zone with nameservers above {name}"));
        }
        zone = zone.base_name();
    }
}

/// `host`'s addresses: from the answer's additional records, else asked.
async fn addresses(
    answer: &Message,
    host: &Name,
    resolvers: &[SocketAddr],
) -> Result<Vec<IpAddr>, String> {
    let of = |m: &Message| -> Vec<IpAddr> {
        m.answers
            .iter()
            .chain(&m.additionals)
            .filter(|r| r.name == *host)
            .filter_map(|r| match &r.data {
                RData::A(a) => Some(IpAddr::V4(a.0)),
                RData::AAAA(a) => Some(IpAddr::V6(a.0)),
                _ => None,
            })
            .collect()
    };
    let glue = of(answer);
    if !glue.is_empty() {
        return Ok(glue);
    }
    let mut out = of(&ask_any(resolvers, host, RecordType::A).await?);
    if out.is_empty() {
        out = of(&ask_any(resolvers, host, RecordType::AAAA).await?);
    }
    Ok(out)
}

/// Asks the resolvers in turn; the first answer wins.
async fn ask_any(
    resolvers: &[SocketAddr],
    name: &Name,
    rtype: RecordType,
) -> Result<Message, String> {
    let mut last = String::from("no resolver");
    for r in resolvers {
        match ask(*r, name, rtype, true).await {
            Ok(m) => return Ok(m),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// One question to `server`: over UDP, again over TCP when the answer is
/// truncated.
async fn ask(
    server: SocketAddr,
    name: &Name,
    rtype: RecordType,
    recursion: bool,
) -> Result<Message, String> {
    let mut q = Message::query();
    q.metadata.recursion_desired = recursion;
    q.add_query(Query::query(name.clone(), rtype));
    let bytes = q.to_vec().map_err(|e| format!("DNS query: {e}"))?;
    let lookup = async {
        let answer = udp(server, &bytes, &q).await?;
        if answer.metadata.truncation {
            tcp(server, &bytes, &q).await
        } else {
            Ok(answer)
        }
    };
    tokio::time::timeout(QUERY_TIMEOUT, lookup)
        .await
        .map_err(|_| {
            format!(
                "{server} did not answer within {} s",
                QUERY_TIMEOUT.as_secs()
            )
        })?
}

async fn udp(server: SocketAddr, bytes: &[u8], q: &Message) -> Result<Message, String> {
    let bind: SocketAddr = if server.is_ipv4() {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let io = |e: std::io::Error| format!("{server}: {e}");
    let sock = UdpSocket::bind(bind).await.map_err(io)?;
    sock.connect(server).await.map_err(io)?;
    sock.send(bytes).await.map_err(io)?;
    let mut buf = vec![0u8; UDP_BUFFER];
    loop {
        let n = sock.recv(&mut buf).await.map_err(io)?;
        // Datagrams that are not the answer to this question are dropped.
        if let Some(m) = answer_to(q, &buf[..n]) {
            return Ok(m);
        }
    }
}

async fn tcp(server: SocketAddr, bytes: &[u8], q: &Message) -> Result<Message, String> {
    let io = |e: std::io::Error| format!("{server} (TCP): {e}");
    let len = u16::try_from(bytes.len()).map_err(|_| "DNS query too long".to_owned())?;
    let mut s = TcpStream::connect(server).await.map_err(io)?;
    let mut framed = Vec::with_capacity(bytes.len() + 2);
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(bytes);
    s.write_all(&framed).await.map_err(io)?;
    let n = usize::from(s.read_u16().await.map_err(io)?);
    let mut buf = vec![0u8; n];
    s.read_exact(&mut buf).await.map_err(io)?;
    answer_to(q, &buf).ok_or_else(|| format!("{server} (TCP): not an answer to the question"))
}

/// `bytes` parsed when they answer `q` (same id, a response, the same
/// question).
fn answer_to(q: &Message, bytes: &[u8]) -> Option<Message> {
    let m = Message::from_vec(bytes).ok()?;
    (m.metadata.id == q.metadata.id
        && m.metadata.message_type == MessageType::Response
        && m.queries == q.queries)
        .then_some(m)
}

/// The `nameserver` lines of `/etc/resolv.conf`, on port 53.
fn system_resolvers() -> Vec<SocketAddr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|t| parse_resolv_conf(&t))
        .unwrap_or_default()
}

fn parse_resolv_conf(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            (words.next()? == "nameserver").then(|| words.next())?
        })
        // A scoped IPv6 address (`fe80::1%eth0`) is skipped.
        .filter_map(|a| a.parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .take(MAX_CHECK_SERVERS)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolv_conf_nameservers_are_read() {
        let text = "# comment\nsearch example.com\nnameserver 10.0.0.2\nnameserver  ::1\nnameserver fe80::1%eth0\nnameserver\noptions ndots:2\n";
        assert_eq!(
            parse_resolv_conf(text),
            vec![
                "10.0.0.2:53".parse::<SocketAddr>().unwrap(),
                "[::1]:53".parse().unwrap()
            ]
        );
    }

    #[test]
    fn only_the_answer_to_the_question_is_taken() {
        let mut q = Message::query();
        q.add_query(Query::query(
            Name::from_ascii("a.test.").unwrap(),
            RecordType::TXT,
        ));
        let mut answer = q.clone();
        answer.metadata.message_type = MessageType::Response;
        assert!(answer_to(&q, &answer.to_vec().unwrap()).is_some());
        let mut other = answer.clone();
        other.metadata.id = q.metadata.id.wrapping_add(1);
        assert!(answer_to(&q, &other.to_vec().unwrap()).is_none());
        assert!(answer_to(&q, &q.to_vec().unwrap()).is_none(), "a query");
        assert!(answer_to(&q, b"\x00\x01garbage").is_none());
    }
}
